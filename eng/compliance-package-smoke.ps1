#Requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Package, [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$DependencySource, [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ExpressionsPackage, [string]$ExpressionsVersion)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/Invoke-Checked.ps1"
. "$PSScriptRoot/Documentation.ps1"
$root = Split-Path $PSScriptRoot -Parent
$Version = & "$PSScriptRoot/get-version.ps1" -Version $Version
if (-not $ExpressionsVersion) { $ExpressionsVersion = & "$PSScriptRoot/get-version.ps1" }
[xml]$centralVersions = Get-Content -LiteralPath "$root/Directory.Packages.props" -Raw
$versioning = $centralVersions.Project.ItemGroup.PackageVersion | Where-Object Include -CEQ 'NuGet.Versioning'
$dependencyVersions = [ordered]@{ 'Spdx.Expressions' = $ExpressionsVersion; 'NuGet.Versioning' = $versioning.Version }
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw "Refusing to reuse package smoke output: $output" }
[void][IO.Directory]::CreateDirectory($output)
$workspace = Join-Path ([IO.Path]::GetTempPath()) ('Spdx.Compliance-consumer-' + [Guid]::NewGuid().ToString('N'))
$feed = [IO.Directory]::CreateDirectory("$workspace/feed").FullName
$name = "Spdx.Compliance.$Version.nupkg"
Copy-Item -LiteralPath $Package -Destination (Join-Path $feed $name)
$localMapping = '<package pattern="Spdx.Compliance"/>'
if ($ExpressionsPackage) {
    Copy-Item -LiteralPath $ExpressionsPackage -Destination $feed
    $localMapping += '<package pattern="Spdx.Expressions"/>'
}
if (Test-Path -LiteralPath $DependencySource -PathType Container) {
    $DependencySource = (Resolve-Path -LiteralPath $DependencySource).ProviderPath
}
$local = [Security.SecurityElement]::Escape($feed)
$dependencies = [Security.SecurityElement]::Escape($DependencySource)
@"
<configuration>
  <packageSources><clear/><add key="candidate" value="$local"/><add key="dependencies" value="$dependencies"/></packageSources>
  <packageSourceMapping>
    <packageSource key="candidate">$localMapping</packageSource>
    <packageSource key="dependencies"><package pattern="*"/></packageSource>
  </packageSourceMapping>
</configuration>
"@ | Set-Content -Encoding utf8 "$workspace/NuGet.Config"
Copy-Item -LiteralPath "$root/global.json" -Destination $workspace
$examples = "$root/Spdx.Compliance.Examples"
Copy-Item -LiteralPath "$examples/Program.cs", "$examples/EvidenceExample.cs", "$examples/EvidenceSetExample.cs",
    "$examples/ReviewExample.cs", "$examples/PersistenceExample.cs", "$examples/NamedLicenseExample.cs" -Destination $workspace
@"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable><ImplicitUsings>disable</ImplicitUsings><TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
  <ItemGroup><PackageReference Include="Spdx.Compliance" Version="[$Version]"/></ItemGroup>
</Project>
"@ | Set-Content -Encoding utf8 "$workspace/Consumer.csproj"
$options = @{ WorkingDirectory = $workspace; Environment = @{
    DOTNET_CLI_HOME = "$workspace/cli-home"; NUGET_PACKAGES = "$workspace/packages"; NUGET_HTTP_CACHE_PATH = "$workspace/http-cache"
    NUGET_PLUGIN_PATHS = ''
} }
Invoke-Checked @options -Arguments @('restore', 'Consumer.csproj', '--configfile', "$workspace/NuGet.Config", '--no-http-cache', '-p:NuGetAudit=false') -LogBase "$output/restore"
$assets = Get-Content -LiteralPath "$workspace/obj/project.assets.json" -Raw | ConvertFrom-Json -AsHashtable
foreach ($dependency in $dependencyVersions.GetEnumerator()) {
    if (-not $assets.libraries.Contains("$($dependency.Key)/$($dependency.Value)")) {
        throw "Consumer did not restore $($dependency.Key) at the expected version $($dependency.Value)."
    }
}
$expressionsName = "spdx.expressions.$ExpressionsVersion.nupkg"
$installedExpressions = "$workspace/packages/spdx.expressions/$ExpressionsVersion/$expressionsName"
$expressionsHash = (Get-FileHash -LiteralPath $installedExpressions).Hash
if ($ExpressionsPackage -and (Get-FileHash -LiteralPath $ExpressionsPackage).Hash -cne $expressionsHash) {
    throw 'Restored Expressions package differs from the paired candidate.'
}
Invoke-Checked @options -Arguments @('build', 'Consumer.csproj', '-c', 'Release', '--no-restore') -LogBase "$output/build"
$assembly = "$workspace/bin/Release/net10.0/Spdx.Compliance.dll"
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($assembly)
if ($info.ProductVersion.Split('+')[0] -cne $Version) { throw "Consumer assembly version differs from $Version." }
$hash = (Get-FileHash -LiteralPath $Package).Hash
$installed = "$workspace/packages/spdx.compliance/$Version/$($name.ToLowerInvariant())"
if ((Get-FileHash -LiteralPath $installed).Hash -cne $hash) { throw 'Restored package differs from the packed candidate.' }
$archive = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Package).ProviderPath)
try {
    foreach ($entry in 'lib/net10.0/Spdx.Compliance.dll', 'lib/net10.0/Spdx.Compliance.xml', 'README.md', 'LICENSE', 'Spdx.Compliance.nuspec') {
        if ($null -eq $archive.GetEntry($entry)) { throw "Compliance package is missing $entry." }
    }
    $stream = $archive.GetEntry('Spdx.Compliance.nuspec').Open()
    try { $specification = [Xml.Linq.XDocument]::Load($stream) }
    finally { $stream.Dispose() }
    $namespace = $specification.Root.Name.Namespace
    $metadata = $specification.Root.Element($namespace + 'metadata')
    if ($metadata.Element($namespace + 'readme').Value -cne 'README.md') {
        throw 'The Compliance package must designate README.md as its package readme.'
    }
    $stream = $archive.GetEntry('README.md').Open()
    try { $readmeHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) }
    finally { $stream.Dispose() }
    if ($readmeHash -cne (Get-FileHash -LiteralPath "$root/Spdx.Compliance/README.md").Hash) {
        throw 'The packed Compliance README differs from the source file.'
    }
    $groups = @($specification.Descendants($namespace + 'group'))
    if ($groups.Count -ne 1 -or $groups[0].Attribute('targetFramework').Value -cne 'net10.0') {
        throw 'Expected one dependency group for net10.0 in the Compliance package.'
    }
    $dependencies = @($groups[0].Elements($namespace + 'dependency'))
    if ($dependencies.Count -ne $dependencyVersions.Count) { throw 'Unexpected Compliance package dependency count.' }
    foreach ($dependency in $dependencyVersions.GetEnumerator()) {
        $matches = @($dependencies | Where-Object { $_.Attribute('id').Value -ceq $dependency.Key })
        if ($matches.Count -ne 1 -or $matches[0].Attribute('version').Value -cne $dependency.Value) {
            throw "Unexpected dependency declaration for $($dependency.Key) in the Compliance package."
        }
    }
    $stream = $archive.GetEntry('lib/net10.0/Spdx.Compliance.dll').Open()
    try { $dllHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) }
    finally { $stream.Dispose() }
}
finally { $archive.Dispose() }
if ((Get-FileHash -LiteralPath $assembly).Hash -cne $dllHash) { throw 'Consumer DLL differs from the candidate.' }
Invoke-Checked @options -Arguments @('bin/Release/net10.0/Consumer.dll') -LogBase "$output/run"
Invoke-Checked @options -Arguments @('bin/Release/net10.0/Consumer.dll', '--evidence') -LogBase "$output/evidence-set"
Invoke-Checked @options -Arguments @('bin/Release/net10.0/Consumer.dll', '--persistence') -LogBase "$output/persistence"
$saved = Get-Content -LiteralPath "$output/persistence.stdout.log" -Raw | ConvertFrom-Json
if ($saved.Saved.selections[0].start -ne 0 -or $saved.Saved.selections[0].operandIndex -ne 0 -or
    $saved.Open.Actions.CurrentActions[0].Kind -cne 'RecordChoice' -or
    $saved.Replay.Decision -cne 'Allow' -or $saved.Replay.Relationship -cne 'ExplicitSelection' -or
    $saved.Stale.Reason -cne 'SelectionMismatch' -or $saved.Limited.IsComplete -ne $false -or
    $saved.Limited.Causes[0].Limit.Kind -cne 'InputCharacters') {
    throw 'The packaged selection example lost a choice, its binding or a budget diagnostic.'
}
Invoke-Checked @options -Arguments @('bin/Release/net10.0/Consumer.dll', '--json') -LogBase "$output/evidence"
$json = Get-Content -LiteralPath "$output/evidence.stdout.log" -Raw | ConvertFrom-Json
if ($json.Verified.Reason -cne 'ChoiceAllowed' -or $json.Strict.Reason -cne 'ProhibitedPresence' -or
    $json.Ambiguous.Relationship -cne 'AmbiguousSelection' -or $json.MandatoryDenial.Decision -cne 'Deny' -or
    $json.Supplied.Agreement -cne 'SuppliedSelection' -or
    $json.Supplied.ActionSourcePointer -cne '/components/1/evidence/licenses/0/expression' -or
    $json.Incomplete.IsComplete -ne $false -or $json.Aggregate.IsComplete -ne $false -or
    $json.StandaloneRecommendation.OperandIndex -ne 0 -or $json.StandaloneRecommendation.CombinedAdviceSuppressed -ne $true -or
    $json.EffectivePair.Audit -cne 'SourceConflict' -or $json.EffectivePair.Adopted -cne 'NoticeUnverified' -or
    $json.EffectivePair.ActionSourceKey -cne 'original-notice-route' -or $json.EffectivePair.Action -cne 'VerifyNotice' -or
    $json.Correction.MarkerFreeCatalog -ne $true -or $json.Correction.Status -cne 'Verified' -or
    $json.Correction.WithoutIdentity -cne 'MissingTrustedIdentity') {
    throw 'The packaged evidence example did not produce the expected JSON outcomes.'
}
Invoke-Checked @options -Arguments @('bin/Release/net10.0/Consumer.dll', '--review') -LogBase "$output/review"
$expectedCollision = @'
Group heading collisions
Review = Complete, groups = 5
  MixedAlternatives
    GPL-3.0-only: 1+12
    LGPL-2.1-only: 17+13
  Exception
    GPL-2.0-only WITH Classpath-exception-2.0: 36+32
  Category "Exception"
    MPL-2.0: 73+7
  Category "MixedAlternatives"
    MPL-2.0: 73+7
  Category "quoted \u0022id\u0022\\path\nnext"
    MPL-2.0: 73+7
Review = Unavailable, groups = 0
'@
$reviewOutput = (Get-Content -LiteralPath "$output/review.stdout.log" -Raw).Replace("`r`n", "`n")
$expectedCollision = $expectedCollision.Replace("`r`n", "`n")
if (-not $reviewOutput.Contains("`n$expectedCollision`n", [StringComparison]::Ordinal)) {
    throw 'The packaged review example did not distinguish group kinds and JSON-escaped category IDs.'
}
Invoke-Checked @options -Arguments @('bin/Release/net10.0/Consumer.dll', '--named-licenses') -LogBase "$output/named-licenses"
$expectedNames = @'
Rule: Example MIT License, MIT in example form -> MIT
Rule: Example BSD Terms -> BSD-2-Clause
Rule: Example MIT Grant -> MIT
Lookup [Example MIT License] = MIT
Lookup [  mit in EXAMPLE form  ] = MIT
Lookup [Example BSD Terms] = BSD-2-Clause
Lookup [Example MIT Grant] = MIT
Lookup [Unknown name] = (no match)
Lookup [  ] = (no match)
Case collision: Duplicate name under ordinal case-insensitive comparison ('EXAMPLE TERMS').
Noncanonical target: Configured license differs from the canonical term ('mit' -> 'MIT').
Deprecated target: Expected an active SPDX license ID ('GPL-2.0').
Plus term: Expected an active SPDX license ID ('GPL-2.0-only+').
Control character: Name contains a control character.
Names-only rule: Expected a license mapping.
Owner-only rule: Expected a license mapping.
Missing array: Expected a namedLicenses array.
Null array: Expected a namedLicenses array.
'@
$namesOutput = (Get-Content -LiteralPath "$output/named-licenses.stdout.log") -join "`n"
if ($namesOutput -cne $expectedNames.Replace("`r`n", "`n")) {
    throw 'The packaged named licenses example did not preserve groups, look up aliases or reject unsupported rules as expected.'
}
# Compile the documented programs alone against the same isolated package.
$snippet = [IO.Directory]::CreateDirectory("$workspace/snippet").FullName
Copy-Item -LiteralPath "$workspace/Consumer.csproj" -Destination $snippet
$options.WorkingDirectory = $snippet
Invoke-Checked @options -Arguments @('restore', 'Consumer.csproj', '--configfile', "$workspace/NuGet.Config", '--no-http-cache', '-p:NuGetAudit=false') -LogBase "$output/snippet-restore"
$count = 0
foreach ($file in 'Spdx.Compliance/README.md', 'docs/compliance-evidence.md') {
    $programs = @(Get-DocumentExamples -Root $root -Files $file)
    if ($programs.Count -eq 0) { throw "Expected a runnable example in $file." }
    foreach ($example in $programs) {
        [IO.File]::WriteAllText("$snippet/Program.cs", $example.Code)
        $log = "$output/snippet-$($example.Name)"
        Invoke-Checked @options -Arguments @('build', 'Consumer.csproj', '-c', 'Release', '--no-restore', '--no-incremental') -LogBase "$log-build"
        Invoke-Checked @options -Arguments @('bin/Release/net10.0/Consumer.dll') -LogBase $log
        $actual = [IO.File]::ReadAllText("$log.stdout.log")
        $errorOutput = [IO.File]::ReadAllText("$log.stderr.log")
        Test-ExampleOutput -Example $example -Output $actual -ErrorOutput $errorOutput
        $count++
    }
}
[ordered]@{ package = $name; sha256 = $hash.ToLowerInvariant(); assemblySha256 = $dllHash.ToLowerInvariant()
    version = $Version; workspace = $workspace; dependencies = $dependencyVersions; expressionsSha256 = $expressionsHash.ToLowerInvariant()
    standaloneSnippetsPassed = $count
    jsonExample = 'evidence.stdout.log'; evidenceExample = 'evidence-set.stdout.log'
    reviewExample = 'review.stdout.log'; namedLicenseExample = 'named-licenses.stdout.log'
    passed = $true } | ConvertTo-Json | Set-Content -Encoding utf8 "$output/result.json"
