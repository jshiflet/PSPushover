Describe 'Send-Pushover encryption' {
    BeforeAll {
        $source = Join-Path $PSScriptRoot '../joshooaj.PSPushover'
        . "$source/Classes/MessagePriority.ps1"
        . "$source/Private/ConvertTo-PlainText.ps1"
        . "$source/Private/Protect-PushoverBody.ps1"
        . "$source/Private/Send-MessageWithAttachment.ps1"
        . "$source/Public/Get-PushoverConfig.ps1"
        . "$source/Public/Send-Pushover.ps1"

        function Read-TestField ([string]$Value) {
            $bytes = [Convert]::FromBase64String($Value)
            $key = [byte[]](0..31)
            $mac = [Security.Cryptography.HMACSHA256]::new($key)
            $aes = [Security.Cryptography.Aes]::Create()
            try {
                $expected = $mac.ComputeHash($bytes, 0, $bytes.Length - 32)
                [Convert]::ToBase64String($bytes[-32..-1]) | Should -BeExactly ([Convert]::ToBase64String($expected))
                $decryptor = $aes.CreateDecryptor($key, [byte[]]$bytes[0..15])
                $compressed = $decryptor.TransformFinalBlock($bytes, 16, $bytes.Length - 48)
                $stream = [IO.MemoryStream]::new($compressed)
                $gzip = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress)
                $reader = [IO.StreamReader]::new($gzip)
                $reader.ReadToEnd()
            } finally {
                if ($reader) { $reader.Dispose() }
                if ($decryptor) { $decryptor.Dispose() }
                $aes.Dispose()
                $mac.Dispose()
            }
        }

        $hex = '000102030405060708090A0B0C0D0E0F101112131415161718191a1b1c1d1e1f'
        $key = ConvertTo-SecureString $hex -AsPlainText -Force
        $credential = ConvertTo-SecureString 'dummy-token' -AsPlainText -Force
    }

    BeforeEach {
        $script:requests = [Collections.Generic.List[object]]::new()
        Mock Get-PushoverConfig {
            @{ ApiUri = 'https://example.invalid'; AppToken = $credential; UserToken = $credential }
        }
        Mock Invoke-RestMethod {
            $script:requests.Add(($Body | ConvertFrom-Json))
            @{ status = 1; receipt = 'test-receipt' }
        }
        Mock Send-MessageWithAttachment { @{ status = 1 } }
    }

    It 'protects all four fields and preserves routing, priority and receipt' {
        $message = "private $([char]0x2603)"
        $url = 'https://example.org/a%20b?x=1&y=2'
        $output = Send-Pushover $message -Title 'private title' -Url $url -UrlTitle 'private link' -Device phone -Tags one,two -MessagePriority Emergency -EncryptionKey $key -Verbose 4>&1
        $output | Should -Contain 'test-receipt'
        $request = $script:requests[0]
        $request.encrypted | Should -Be 1
        $request.device | Should -Be phone
        $request.tags | Should -Be 'one,two'
        $request.priority | Should -Be 2
        Read-TestField $request.message | Should -BeExactly $message
        Read-TestField $request.title | Should -BeExactly 'private title'
        Read-TestField $request.url | Should -BeExactly $url
        Read-TestField $request.url_title | Should -BeExactly 'private link'
        "$output $($request | ConvertTo-Json)" | Should -Not -Match "private|example.org|$hex"
    }

    It 'uses fresh IVs for repeated fields and pipeline items' {
        'same', 'same' | Send-Pushover -Title same -EncryptionKey $key | Out-Null
        $script:requests.Count | Should -Be 2
        $ivs = foreach ($request in $script:requests) {
            $request.url | Should -BeNullOrEmpty
            foreach ($value in $request.message, $request.title) {
                Read-TestField $value | Should -BeExactly 'same'
                [Convert]::ToBase64String([Convert]::FromBase64String($value), 0, 16)
            }
        }
        ($ivs | Select-Object -Unique).Count | Should -Be 4
    }

    It 'rejects invalid keys and unprotected attachments before sending' {
        foreach ($bad in '123', ('z' * 64), ($hex + [char]10)) {
            $invalid = ConvertTo-SecureString $bad -AsPlainText -Force
            { Send-Pushover test -EncryptionKey $invalid } | Should -Throw '*64 hexadecimal*'
        }
        { Send-Pushover test -EncryptionKey $null } | Should -Throw
        { Send-Pushover test -EncryptionKey $key -Attachment @(1,2) } | Should -Throw '*Attachments*'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
        Should -Invoke Send-MessageWithAttachment -Times 0 -Exactly
    }

    It 'keeps ordinary JSON and attachment sends unchanged without a key' {
        Send-Pushover test | Out-Null
        $script:requests[0].message | Should -BeExactly test
        $script:requests[0].PSObject.Properties.Name | Should -Not -Contain encrypted
        Send-Pushover test -Attachment @(1,2)
        Should -Invoke Send-MessageWithAttachment -Times 1 -Exactly
    }
}
