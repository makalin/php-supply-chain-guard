rule high_entropy {
    meta:
        description = "Detects high entropy sections indicating packed or obfuscated code"
        severity = "high"
    condition:
        entropy > 7.5
}

rule rwx_section {
    meta:
        description = "Detects sections with read, write, and execute permissions"
        severity = "high"
    condition:
        section_flags contains "RWX"
}

rule suspicious_imports {
    meta:
        description = "Detects suspicious function imports"
        severity = "medium"
    condition:
        any of (system, exec, popen, WinExec, CreateProcess, ShellExecute)
}

rule suspicious_strings {
    meta:
        description = "Detects suspicious strings in binary content"
        severity = "medium"
    condition:
        any of ($url_patterns, $ip_patterns, $base64_patterns)
}

rule packed_binary {
    meta:
        description = "Detects packed or obfuscated binaries"
        severity = "medium"
    condition:
        entropy > 7.5 and not stripped
}

rule stripped_binary {
    meta:
        description = "Detects binaries with stripped symbols"
        severity = "low"
    condition:
        stripped == true
}

rule missing_signature {
    meta:
        description = "Detects binaries without digital signatures"
        severity = "low"
    condition:
        signature == null
}