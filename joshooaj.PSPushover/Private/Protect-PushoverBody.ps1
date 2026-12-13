function Protect-PushoverBody {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]
        $Body,

        [Parameter(Mandatory)]
        [securestring]
        $EncryptionKey
    )

    $invalidKey = 'EncryptionKey must contain exactly 64 hexadecimal characters.'
    if ($EncryptionKey.Length -ne 64) {
        throw $invalidKey
    }

    $key = [byte[]]::new(32)
    $aes = $hmac = $null
    try {
        # Decode directly from a temporary UTF-16 buffer to avoid immutable key strings.
        $marshal = [Runtime.InteropServices.Marshal]
        $pointer = $marshal::SecureStringToBSTR($EncryptionKey)
        try {
            for ($i = 0; $i -lt $key.Length; $i++) {
                $high = [char]($marshal::ReadInt16($pointer, 4 * $i) -band 0xffff)
                $low = [char]($marshal::ReadInt16($pointer, 4 * $i + 2) -band 0xffff)
                if (-not [uri]::IsHexDigit($high) -or -not [uri]::IsHexDigit($low)) {
                    throw $invalidKey
                }
                $key[$i] = 16 * [uri]::FromHex($high) + [uri]::FromHex($low)
            }
        } finally {
            $marshal::ZeroFreeBSTR($pointer)
        }

        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = $key
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $hmac = [System.Security.Cryptography.HMACSHA256]::new($key)

        # Each field has its own IV and authentication tag (https://pushover.net/api).
        foreach ($field in 'message', 'title', 'url', 'url_title') {
            if ([string]::IsNullOrEmpty($Body[$field])) {
                $Body.Remove($field)
                continue
            }

            # Uri.ToString() can unescape percent-encoded characters.
            $value = $Body[$field]
            if ($value -is [uri]) { $value = $value.OriginalString }
            $plain = [Text.Encoding]::UTF8.GetBytes($value)
            $buffer = [IO.MemoryStream]::new()
            try {
                $gzip = [IO.Compression.GZipStream]::new($buffer, [IO.Compression.CompressionMode]::Compress, $true)
                try {
                    $gzip.Write($plain, 0, $plain.Length)
                } finally {
                    # Finish the gzip trailer before encrypting.
                    $gzip.Dispose()
                }
                $compressed = $buffer.ToArray()
            } finally {
                $buffer.Dispose()
            }

            $aes.GenerateIV()
            $encryptor = $aes.CreateEncryptor()
            try {
                $ciphertext = $encryptor.TransformFinalBlock($compressed, 0, $compressed.Length)
            } finally {
                $encryptor.Dispose()
            }

            [byte[]]$payload = $aes.IV + $ciphertext
            $Body[$field] = [Convert]::ToBase64String($payload + $hmac.ComputeHash($payload))
        }
        $Body.encrypted = 1
    } finally {
        [Array]::Clear($key, 0, $key.Length)
        if ($null -ne $aes) { $aes.Dispose() }
        if ($null -ne $hmac) { $hmac.Dispose() }
    }
}
