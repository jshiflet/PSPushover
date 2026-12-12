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

    $hex = $EncryptionKey | ConvertTo-PlainText
    if ($hex -cnotmatch '\A[0-9a-fA-F]{64}\z') {
        throw 'EncryptionKey must contain exactly 64 hexadecimal characters.'
    }

    $key = [byte[]]::new(32)
    $aes = $hmac = $null
    try {
        for ($i = 0; $i -lt $key.Length; $i++) {
            $key[$i] = [Convert]::ToByte($hex.Substring(2 * $i, 2), 16)
        }
        $hex = $null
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
