using System;

namespace Spdx.Compliance {
    static class ResultJson {
        internal static void RejectDeserialization() {
            const string message = "Compliance results do not support JSON deserialization. Evaluate the original inputs again.";
            throw new NotSupportedException(message);
        }
    }
}
