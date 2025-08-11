rule Ransomware_Encrypted_File_Extensions
{
    meta:
        description = "Detects common ransomware encrypted file extensions"
        author = "Silas"
        date = "2025-08-11"
        threat = "Ransomware activity"
    strings:
        $ext1 = ".locky" nocase
        $ext2 = ".crypt" nocase
        $ext3 = ".encrypted" nocase
        $ext4 = ".cerber" nocase
        $ext5 = ".zepto" nocase
    condition:
        any of ($ext1, $ext2, $ext3, $ext4, $ext5)
}
