rule suspicious_strings {
    strings:
        $a = "malware"
        $b = "virus"
        $c = "trojan"
    condition:
        any of them
}