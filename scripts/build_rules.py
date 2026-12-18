#!/usr/bin/env python3
"""data/rules.json 생성기.

규칙은 이 파일에서 파이썬 raw 문자열로 작성하고, 실행하면 JSON 으로 내보낸다.
(정규식 이스케이프를 JSON 에서 직접 쓰면 실수하기 쉽기 때문)

    python3 scripts/build_rules.py

정규식은 JavaScript 문법 기준이며, 로컬(파이썬) 버전과 공유할 수 있도록
가변 길이 lookbehind 같은 JS 전용 문법은 피한다.

scopes:
  text    — 텍스트 파일 내용 (스크립트, 소스코드, 설정 파일 등)
  strings — 실행 파일 등 바이너리에서 추출한 문자열
  vba     — Office 문서에서 추출한 VBA 매크로 소스
  doc     — PDF/RTF 문서 내부 (압축 해제된 스트림 포함)

선택 항목: exts, excludeExts, paths, flags, maxLength(이보다 긴 텍스트에는 적용하지 않음 — 큰 번들 파일 오탐 방지)
"""
import json
import os
import re
import datetime

ALL = ["text", "strings", "vba", "doc"]
TS = ["text", "strings"]
DOCS = [".md", ".markdown", ".txt", ".rst", ".adoc", ".textile"]
CODE = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".c", ".cc", ".cpp", ".h", ".hpp", ".java", ".kt", ".go", ".rs",
        ".rb", ".php", ".cs", ".swift", ".m", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".lua", ".pl", ".scala", ".vue", ".svelte", ".dart"]
SCRIPTS = [".js", ".mjs", ".cjs", ".ps1", ".psm1", ".py", ".vbs", ".vbe", ".bat", ".cmd", ".sh", ".bash", ".php", ".hta", ".wsf",
           ".jse", ".pl", ".rb", ".html", ".htm", ".svg", ".lua", ""]

R = []
BIG = 3_000_000  # 이보다 긴 텍스트(대형 번들·AI 런타임 등)에는 '명령 예시'가 데이터로 들어 있어 오탐이 잦다
NOISY_IN_BIG = {'DL-CURL-PIPE-SH', 'DL-PS-HIDDEN', 'OBF-SHELLCODE-ESCAPES', 'PERSIST-SHELL-RC', 'EVADE-HISTORY', 'DESTROY-RANSOM-NOTE', 'DESTROY-WIPE', 'DESTROY-HOME-WIPE', 'STEAL-MAC-KEYCHAIN', 'STEAL-CREDENTIAL-FILES', 'RECON-COMMANDS', 'WEBSHELL-KNOWN', 'DL-CURL-PIPE-SH-BIN', 'EVADE-MAC-QUARANTINE-BIN'}


def rule(id, severity, category, title, description, patterns, match="any", scopes=None, flags="i", **kw):
    r = {
        "id": id,
        "title": title,
        "severity": severity,
        "category": category,
        "description": description,
        "scopes": scopes or ["text"],
        "match": match,
        "flags": flags,
        "patterns": patterns,
    }
    r.update(kw)
    if id in NOISY_IN_BIG and "maxLength" not in r:
        r["maxLength"] = BIG
    R.append(r)


# ───────────────────────── 테스트 ─────────────────────────
rule("TEST-EICAR", "critical", "테스트", "EICAR 백신 테스트 파일",
     "백신 동작 확인용 표준 테스트 문자열입니다. 실제로 해롭지는 않지만, 검사기가 정상 동작하는지 확인하는 데 쓰입니다.",
     [r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*"], scopes=ALL, flags="")

# ───────────────────────── 원격 제어 (리버스 셸) ─────────────────────────
rule("RS-BASH-DEVTCP", "critical", "원격제어", "Bash 리버스 셸",
     "셸의 입출력을 원격 서버로 연결해 공격자가 이 컴퓨터를 원격으로 조종할 수 있게 합니다.",
     [r"\b(ba|z|k)?sh\s+-i\s*[>&0-9 ]*\/dev\/(tcp|udp)\/", r"\bexec\s+\d+<>\s*\/dev\/(tcp|udp)\/", r"0<&\d+\s*;\s*exec\s+\d+<>\/dev\/tcp"],
     scopes=ALL, excludeExts=DOCS)
rule("RS-NETCAT", "critical", "원격제어", "Netcat 리버스/바인드 셸",
     "netcat 으로 셸을 네트워크에 연결합니다. 원격 접속 백도어의 대표적인 형태입니다.",
     [r"\bn(c|cat|etcat)(\.exe)?\b[^\n|;]{0,80}\s-[a-z]*e\s*\"?(\/bin\/(ba|z)?sh|cmd(\.exe)?|powershell)",
      r"mkfifo\s+\S+[^\n]{0,160}\|\s*n(c|cat)\b", r"\brm\s+(-f\s+)?\/tmp\/f\s*;\s*mkfifo"],
     scopes=ALL, excludeExts=DOCS)
rule("RS-PYTHON", "high", "원격제어", "Python 리버스 셸",
     "소켓 연결에 셸 입출력을 연결하는 파이썬 코드입니다.",
     [r"socket\.socket\(", r"\.connect\(\s*\(", r"(os\.dup2\(|pty\.spawn\(\s*[\"']\/bin\/(ba)?sh|subprocess\.(call|Popen|run)\(\s*\[\s*[\"'](\/bin\/(ba|z)?sh|cmd(\.exe)?|powershell)[\"']\s*(,\s*[\"']-i[\"'])?\s*\])"],
     match="all", scopes=TS, excludeExts=DOCS)
rule("RS-POWERSHELL", "critical", "원격제어", "PowerShell 리버스 셸",
     "TCP 연결로 받은 명령을 그대로 실행하는 PowerShell 원격 셸입니다.",
     [r"Net\.Sockets\.TCPClient", r"GetStream\(\)", r"(\biex\b|Invoke-Expression|\|\s*Out-String)"],
     match="all", scopes=ALL, excludeExts=DOCS)
rule("RS-SCRIPT-ONELINER", "critical", "원격제어", "스크립트 언어 리버스 셸 (Perl/PHP/Ruby)",
     "한 줄짜리 원격 셸 코드입니다.",
     [r"perl\s+-e\s*['\"][^\n]{0,200}socket[^\n]{0,300}exec", r"php\s+-r\s*['\"][^\n]{0,120}fsockopen",
      r"ruby\s+-rsocket\s+-e", r"fsockopen\([^)]{0,120}\)\s*;[^\n]{0,120}(exec|shell_exec|system|proc_open|popen)\(\s*['\"]\/bin\/(ba)?sh"],
     scopes=ALL, excludeExts=DOCS)
rule("RS-SOCAT", "high", "원격제어", "Socat 원격 셸", "socat 으로 셸을 네트워크에 연결합니다.",
     [r"\bsocat\b[^\n]{0,120}exec:[^\n]{0,40}\b(ba|z)?sh\b"], scopes=ALL, excludeExts=DOCS)
rule("RS-NODE", "high", "원격제어", "Node.js 리버스 셸", "네트워크 소켓과 셸 프로세스의 입출력을 서로 연결합니다.",
     [r"require\(\s*['\"](node:)?net['\"]\s*\)", r"spawn\(\s*['\"](\/bin\/(ba|z)?sh|cmd(\.exe)?|powershell(\.exe)?)['\"]", r"\.pipe\(\s*\w+\.stdin\s*\)"],
     match="all", scopes=TS)

# ───────────────────────── 다운로드 / 실행 ─────────────────────────
rule("DL-PS-CRADLE", "high", "다운로드/실행", "PowerShell 다운로드 후 즉시 실행",
     "인터넷에서 코드를 받아 디스크에 저장하지 않고 메모리에서 바로 실행합니다 (파일리스 공격의 전형).",
     [r"(\biex\b|Invoke-Expression)\s*\(+\s*(New-Object\s+(System\.)?Net\.WebClient|\[(System\.)?Net\.WebClient\]|iwr\s|irm\s|Invoke-WebRequest|Invoke-RestMethod|\(\s*New-Object\s+(System\.)?Net\.WebClient)",
      r"(\biex\b|Invoke-Expression)\s*\(?\s*\$\w+\.(DownloadString|DownloadData)\s*\(",
      r"(DownloadString|Invoke-WebRequest|\biwr\s|Invoke-RestMethod|\birm\s)[^\n]{0,250}\|\s*(iex|Invoke-Expression)\b"],
     scopes=ALL, excludeExts=DOCS)
rule("DL-PS-ENCODED", "high", "난독화", "Base64 로 인코딩된 PowerShell 명령",
     "실행할 명령을 Base64 로 감춰 실행합니다. 악성 스크립트에서 매우 흔한 은닉 방법입니다.",
     [r"\b(powershell|pwsh)(\.exe)?\b[^\n]{0,160}\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+/]{40,}={0,2}"],
     scopes=ALL, excludeExts=DOCS)
rule("DL-PS-HIDDEN", "medium", "방어 회피", "숨김 창 + 실행 정책 우회 PowerShell",
     "창을 숨기고 프로필·실행 정책을 무시하도록 PowerShell 을 실행합니다. 악성 실행 체인에서 흔한 옵션 조합입니다.",
     [r"\s[-/]w(in(dow(style)?)?)?\s+(h(idden)?|1)\b", r"\s[-/]nop(rofile)?\b", r"\s[-/](ep|ex|exec|executionpolicy)\s+(bypass|unrestricted)\b", r"\s[-/]noni(nteractive)?\b"],
     match=3, scopes=ALL, excludeExts=DOCS)
rule("DL-PS-REFLECTIVE", "high", "코드 인젝션", "메모리에서 .NET 어셈블리 로드",
     "다운로드하거나 디코딩한 실행 코드를 파일 없이 메모리에 바로 올려 실행합니다.",
     [r"\[(System\.)?Reflection\.Assembly\]::Load(File|WithPartialName)?\s*\(", r"(FromBase64String|DownloadData|WebClient|GzipStream|DeflateStream)"],
     match="all", scopes=ALL)
rule("DL-CURL-PIPE-SH", "medium", "다운로드/실행", "원격 스크립트를 내려받아 바로 실행",
     "인터넷에서 받은 스크립트를 검토 없이 셸에 넘겨 실행합니다. 설치 스크립트에서도 쓰이지만 악성 드로퍼의 기본 패턴입니다.",
     [r"\b(curl|wget)\b[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b", r"\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b", r"\b(ba|z)?sh\s+<\(\s*(curl|wget)\b",
      r"\b(curl|wget)\b[^\n|;]{0,200}\|\s*(python3?|perl|ruby|node)\b"],
     scopes=["text", "vba", "doc"], excludeExts=DOCS)
rule("DL-CURL-PIPE-SH-BIN", "low", "다운로드/실행", "실행 파일 안에 원격 스크립트 실행 명령",
     "실행 파일 안에 인터넷에서 스크립트를 받아 바로 실행하는 명령이 들어 있습니다. 설치 도우미일 수도 있지만 드로퍼의 특징이기도 합니다.",
     [r"\b(curl|wget)\b[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b"], scopes=["strings"])
rule("DL-TMP-DROPPER", "high", "다운로드/실행", "임시 폴더에 내려받아 실행 권한 부여",
     "파일을 /tmp 같은 임시 폴더에 내려받아 실행 권한을 주고 실행합니다. Linux 봇넷·채굴기 드로퍼의 전형적인 형태입니다.",
     [r"\b(curl|wget|tftp|busybox\s+wget)\b[^\n]{0,200}(-O|-o|>)\s*\S*\/(tmp|dev\/shm|var\/tmp|var\/run)\/", r"chmod\s+(\+x|[0-7]*7[0-7]*|a\+x|u\+x)\s+\S*\/(tmp|dev\/shm|var\/tmp|var\/run)\/"],
     match="all", scopes=ALL, excludeExts=DOCS)
rule("DL-LOLBIN-CERTUTIL", "high", "다운로드/실행", "certutil 로 파일 다운로드/디코딩",
     "Windows 기본 도구 certutil 을 악용해 파일을 내려받거나 숨긴 페이로드를 복원합니다.",
     [r"certutil(\.exe)?\s+[^\n]{0,60}[-/]urlcache[^\n]{0,40}[-/]f\b", r"certutil(\.exe)?\s+[^\n]{0,40}[-/](decode|decodehex)\s"],
     scopes=ALL, excludeExts=DOCS)
rule("DL-LOLBIN-MSHTA", "high", "다운로드/실행", "mshta 로 원격/인라인 스크립트 실행",
     "mshta 는 HTML 애플리케이션을 실행하는 Windows 도구로, 원격 스크립트를 실행하는 데 자주 악용됩니다.",
     [r"\bmshta(\.exe)?\s+[\"']?(https?:|vbscript:|javascript:|about:|\\\\)"], scopes=ALL, excludeExts=DOCS)
rule("DL-LOLBIN-REGSVR32", "high", "다운로드/실행", "regsvr32 원격 스크립틀릿 실행 (Squiblydoo)",
     "regsvr32 로 원격 스크립트를 실행해 응용 프로그램 통제를 우회하는 기법입니다.",
     [r"regsvr32(\.exe)?[^\n]{0,80}[-/]i:\s*[\"']?(https?:|\\\\)", r"regsvr32(\.exe)?[^\n]{0,80}scrobj\.dll"], scopes=ALL, excludeExts=DOCS)
rule("DL-LOLBIN-RUNDLL32", "high", "다운로드/실행", "rundll32 악용",
     "rundll32 로 스크립트·원격 파일·URL 처리기를 실행합니다.",
     [r"rundll32(\.exe)?\s+[\"']?javascript:", r"rundll32(\.exe)?[^\n]{0,60}(url\.dll|ieframe\.dll|zipfldr\.dll|shell32\.dll|advpack\.dll|pcwutl\.dll)\s*,\s*(OpenURL|FileProtocolHandler|RouteTheCall|ShellExec_RunDLL|LaunchINFSection|RegisterOCX|LaunchApplication)",
      r"rundll32(\.exe)?\s+[\"']?\\\\[\w.\-]+\\"], scopes=ALL, excludeExts=DOCS)
rule("DL-LOLBIN-OTHER", "medium", "다운로드/실행", "Windows 기본 도구를 이용한 다운로드/실행",
     "bitsadmin, wmic, msiexec, forfiles 등 기본 도구를 악용한 다운로드·실행 명령입니다.",
     [r"bitsadmin(\.exe)?\s+[^\n]{0,40}\/(transfer|addfile)", r"wmic(\.exe)?\s+[^\n]{0,80}process\s+call\s+create",
      r"wmic(\.exe)?\s+[^\n]{0,60}\/format:\s*[\"']?https?:", r"msiexec(\.exe)?\s+[^\n]{0,30}\/[iq][^\n]{0,10}\s+[\"']?https?:",
      r"forfiles(\.exe)?\s+[^\n]{0,80}\/c\s+[\"']?(cmd|powershell)", r"\bcmstp(\.exe)?\s+[^\n]{0,20}\/s\b", r"\bInstallUtil(\.exe)?\s+[^\n]{0,30}\/U\b"],
     scopes=ALL, excludeExts=DOCS)
rule("DL-WSH-DOWNLOADER", "high", "다운로드/실행", "스크립트 다운로더 (VBScript/JScript)",
     "Windows 스크립트가 인터넷에서 파일을 받아 저장하거나 실행합니다.",
     [r"(MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP)[\s\S]{0,600}(ADODB\.Stream|SaveToFile|WScript\.Shell|Shell\.Application|ShellExecute)",
      r"(ADODB\.Stream|WScript\.Shell|Shell\.Application)[\s\S]{0,600}(MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP)"],
     exts=[".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".html", ".htm", ".bas", ".cls"])
rule("DL-JS-ACTIVEX", "high", "다운로드/실행", "JScript/HTA 에서 시스템 명령 실행",
     "ActiveX 개체로 셸 명령을 실행합니다. 메일 첨부 .js/.hta 악성코드의 전형입니다.",
     [r"new\s+ActiveXObject\(\s*[\"'](WScript\.Shell|Shell\.Application)", r"\.(Run|Exec|ShellExecute)\s*\("],
     match="all", exts=[".js", ".jse", ".wsf", ".hta", ".html", ".htm", ".sct", ".wsc"])
rule("DL-REMOTE-EVAL", "high", "다운로드/실행", "원격에서 받은 코드를 바로 실행",
     "서버에서 내려받은 내용을 eval/exec 로 그대로 실행합니다. 공격자가 원할 때 언제든 코드를 바꿔 실행할 수 있는 백도어 구조입니다.",
     [r"\bexec\s*\(\s*(requests\.get|urlopen|urllib\.request\.urlopen|httpx\.get)\([^)]*\)\s*\.(text|content|read\(\))",
      r"\b(eval|new\s+Function)\s*\(\s*(\w+\.data|\w+\.body|\w+\.responseText|await\s+\w+\.text\(\))\s*\)",
      r"\.then\(\s*\(?\s*\w+\s*\)?\s*=>\s*(eval|new\s+Function)\s*\(",
      r"\beval\s*\(\s*(file_get_contents|curl_exec)\s*\(\s*['\"]https?:"],
     scopes=TS, excludeExts=DOCS)
rule("DL-CLICKFIX", "high", "피싱", "클립보드에 실행 명령 복사 (ClickFix 가짜 인증)",
     "웹페이지가 사용자의 클립보드에 악성 명령을 몰래 복사하고 'Win+R 후 붙여넣기'를 유도하는 공격(ClickFix/가짜 CAPTCHA)입니다.",
     [r"(writeText|setData|clipboardData)\s*\([^)]{0,600}(powershell|mshta|cmd(\.exe)?\s*\/[ck]|curl\s+-|\biex\b|bitsadmin|msiexec|conhost|osascript|\|\s*(ba|z)?sh)"],
     scopes=["text"])

# ───────────────────────── 난독화 ─────────────────────────
rule("OBF-JS-EVAL-DECODE", "high", "난독화", "디코딩한 코드를 eval 로 실행",
     "인코딩된 문자열을 풀어서 바로 실행합니다. 코드 내용을 숨기려는 악성 스크립트의 전형적인 형태입니다.",
     [r"\beval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode|Buffer\.from|escape)\s*\(",
      r"\bnew\s+Function\s*\(\s*(atob|Buffer\.from|unescape|decodeURIComponent)\s*\(",
      r"\b(setTimeout|setInterval)\s*\(\s*(atob|unescape)\s*\(", r"document\.write\s*\(\s*(unescape|atob)\s*\("],
     scopes=ALL)
rule("OBF-JS-OBFUSCATOR", "medium", "난독화", "자바스크립트 난독화 도구 흔적",
     "_0x1a2b 같은 이름의 변수가 대량으로 사용되었습니다. obfuscator.io 등 난독화 도구의 특징이며, 악성 npm 패키지·웹 스키머에서 자주 보입니다.",
     [{"re": r"\b_0x[0-9a-f]{4,6}\b", "min": 40}], flags="", scopes=["text"])
rule("OBF-JS-PACKER", "low", "난독화", "자바스크립트 패커 (p,a,c,k,e,d)",
     "오래된 JS 압축/난독화 방식입니다. 정상 사이트에도 있지만 악성 리디렉션 스크립트에서 자주 쓰입니다.",
     [r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)"], scopes=["text"])
rule("OBF-SHELLCODE-ESCAPES", "medium", "난독화", "쉘코드로 보이는 바이트 문자열",
     "\\x90\\xeb... 처럼 길게 이어진 16진수 이스케이프·유니코드 이스케이프는 쉘코드(기계어) 를 숨겨 넣은 것일 수 있습니다.",
     [r"(\\x[0-9a-fA-F]{2}){120,}", r"(%u[0-9a-fA-F]{4}){30,}"],
     scopes=["text", "doc", "vba"], exts=SCRIPTS + [".vba", ".bas", ".pdf", ".rtf", ".doc", ".docm", ".xls", ".xlsm"])
rule("OBF-B64-BLOB", "low", "난독화", "스크립트 안의 대용량 Base64 데이터",
     "스크립트에 매우 긴 Base64 문자열이 들어 있습니다. 숨겨진 실행 파일이나 2단계 페이로드일 수 있습니다 (이미지·폰트 데이터일 수도 있음).",
     [r"[A-Za-z0-9+/]{4000,}={0,2}"], exts=[".ps1", ".psm1", ".py", ".vbs", ".vbe", ".bat", ".cmd", ".sh", ".php", ".hta", ".wsf", ".jse", ".pl", ".rb", ".lnk"], scopes=["text"])
rule("OBF-PY-EXEC-DECODE", "high", "난독화", "디코딩/압축 해제한 파이썬 코드를 exec 로 실행",
     "코드를 Base64·zlib·marshal 등으로 숨겨 두었다가 실행합니다. 악성 PyPI 패키지와 정보 탈취 도구의 전형적인 형태입니다.",
     [r"\bexec\s*\(\s*(base64\.(b64|b32|b85|a85)decode|zlib\.decompress|marshal\.loads|bytes\.fromhex|codecs\.decode|lzma\.decompress|bz2\.decompress|gzip\.decompress|__import__\(\s*['\"](base64|zlib|marshal|codecs|lzma)['\"]\s*\))",
      r"\beval\s*\(\s*compile\s*\(\s*(base64|zlib|marshal)", r"\bexec\s*\(\s*\(?\s*lambda[^\n]{0,60}(b64decode|decompress|fromhex)",
      r"\bexec\s*\(\s*''\.join\s*\(\s*(map\s*\(\s*chr|chr\()"],
     scopes=TS)
rule("OBF-PY-ARMOR", "low", "난독화", "파이썬 코드 보호기(PyArmor 등) 사용",
     "상용 난독화 도구로 보호된 파이썬 코드입니다. 정상 상용 제품도 쓰지만, 깃허브로 배포되는 정보 탈취 도구들이 자주 사용합니다.",
     [r"__pyarmor__\s*\(", r"pyarmor_runtime", r"from\s+pytransform\s+import\s+pyarmor"], scopes=["text"])
rule("OBF-PS", "medium", "난독화", "PowerShell 문자열 난독화",
     "문자 코드 조합·XOR·문자열 치환을 반복해 실제 명령을 숨깁니다.",
     [r"(\[char\]\s*\(?\s*\d{2,3}\s*\)?\s*\+\s*){10,}", r"-join\s*\(\s*\(?\s*\d{2,3}\s*,\s*\d{2,3}\s*,\s*\d{2,3}",
      r"FromBase64String[^\n]{0,300}-bxor", r"(\.Replace\(\s*['\"][^'\"]{1,6}['\"]\s*,\s*['\"][^'\"]{0,2}['\"]\s*\)\s*){4,}",
      r"\$\{[^}]{0,3}\}\s*=\s*\+\s*\$\(\s*\)", r"&\s*\(\s*\$\w+\[\d+\]\s*\+\s*\$\w+\[\d+\]"],
     scopes=ALL)
rule("OBF-BATCH", "medium", "난독화", "배치 파일 문자열 조각 난독화",
     "%변수:~3,1% 처럼 문자 하나씩 잘라 붙여 명령을 숨기는 배치 파일 난독화입니다.",
     [{"re": r"%[\w#$@]{1,30}:~-?\d+,-?\d+%", "min": 25}], exts=[".bat", ".cmd"])
rule("OBF-VBA-CHR", "medium", "난독화", "Chr() 문자 조합 난독화",
     "명령 문자열을 Chr(숫자) 를 수십 번 이어 붙여 숨깁니다.",
     [{"re": r"\bChr[BW]?\$?\s*\(\s*&?[hH]?\d+\s*([-+*\/]|xor|Mod)?\s*\d*\s*\)", "min": 40}],
     scopes=["vba", "text"], exts=[".vbs", ".vbe", ".bas", ".cls", ".frm", ".hta", ".wsf", ".doc", ".docm", ".dotm", ".xls", ".xlsm", ".xlsb", ".xlam", ".ppt", ".pptm", ".bin", ".rtf", ".docx", ".xlsx", ""])

# ───────────────────────── 지속성 (재부팅 후 자동 실행) ─────────────────────────
rule("PERSIST-REG-RUN", "high", "지속성", "레지스트리 Run 키에 자동 실행 등록",
     "윈도우가 켜질 때마다 프로그램이 자동 실행되도록 레지스트리를 수정합니다.",
     [r"reg(\.exe)?\s+add\s+[\"']?(HK(CU|LM)|HKEY_(CURRENT_USER|LOCAL_MACHINE))[^\n]{0,80}CurrentVersion\\{1,2}Run",
      r"(New|Set)-ItemProperty[^\n]{0,120}CurrentVersion\\{1,2}Run", r"RegWrite\s*\(?\s*[\"']HK(CU|LM)[^\n]{0,80}CurrentVersion\\{1,2}Run"],
     scopes=ALL, excludeExts=DOCS)
rule("PERSIST-RUNKEY-STRING", "low", "지속성", "자동 실행 레지스트리 경로 참조",
     "자동 실행 레지스트리 경로가 들어 있습니다. 정상 프로그램도 시작 프로그램 등록에 쓰지만 악성코드가 지속성을 얻는 가장 흔한 방법입니다.",
     [r"Microsoft\\{1,2}Windows\\{1,2}CurrentVersion\\{1,2}(Run|RunOnce|RunServices|Policies\\{1,2}Explorer\\{1,2}Run)\b",
      r"Microsoft\\{1,2}Windows NT\\{1,2}CurrentVersion\\{1,2}Winlogon\\{1,2}(Shell|Userinit)"],
     scopes=["strings"])
rule("PERSIST-WINLOGON", "high", "지속성", "Winlogon Shell/Userinit 변경",
     "로그인 시 실행되는 프로그램을 바꿔치기합니다.",
     [r"(reg(\.exe)?\s+add|Set-ItemProperty|RegWrite)[^\n]{0,120}Winlogon[^\n]{0,60}(Shell|Userinit)"], scopes=ALL, excludeExts=DOCS)
rule("PERSIST-SCHTASKS", "medium", "지속성", "예약 작업 등록",
     "작업 스케줄러에 작업을 등록해 주기적으로 또는 로그인 시 실행되게 합니다.",
     [r"schtasks(\.exe)?\s+\/create\b", r"Register-ScheduledTask\b", r"New-ScheduledTaskAction\b"], scopes=ALL, excludeExts=DOCS)
rule("PERSIST-STARTUP-FOLDER", "medium", "지속성", "시작프로그램 폴더 사용",
     "시작프로그램 폴더에 파일을 넣어 로그인할 때마다 실행되게 합니다.",
     [r"\\Start Menu\\{1,2}Programs\\{1,2}Startup", r"shell:startup", r"GetFolderPath\(\s*['\"]?Startup", r"SpecialFolder\.Startup\b"],
     scopes=ALL, excludeExts=DOCS)
rule("PERSIST-IFEO", "high", "지속성", "Image File Execution Options 디버거 하이재킹",
     "특정 프로그램이 실행될 때 대신 다른 프로그램이 실행되게 하는 기법입니다 (접근성 백도어 등).",
     [r"Image File Execution Options", r"(\bDebugger\b|GlobalFlag|SilentProcessExit|MonitorProcess)"], match="all", scopes=ALL, excludeExts=DOCS)
rule("PERSIST-WMI", "high", "지속성", "WMI 이벤트 구독 (파일리스 지속성)",
     "WMI 이벤트에 명령을 묶어 파일 없이 계속 실행되게 하는 고급 지속성 기법입니다.",
     [r"__EventFilter", r"(CommandLineEventConsumer|ActiveScriptEventConsumer)", r"__FilterToConsumerBinding"], match=2, scopes=ALL, excludeExts=DOCS)
rule("PERSIST-STICKYKEYS", "critical", "지속성", "접근성 프로그램 백도어 (sethc/utilman)",
     "로그인 화면의 고정키·접근성 프로그램을 cmd.exe 로 바꿔 비밀번호 없이 관리자 셸을 얻는 백도어입니다.",
     [r"(copy|move|Copy-Item)[^\n]{0,80}cmd\.exe[^\n]{0,80}(sethc|utilman|osk|magnify|narrator|displayswitch)\.exe",
      r"Image File Execution Options\\{1,2}(sethc|utilman|osk|magnify|narrator)\.exe"], scopes=ALL, excludeExts=DOCS)
rule("PERSIST-CRON", "medium", "지속성", "cron 작업 등록",
     "주기적으로 명령이 실행되도록 cron 을 수정합니다. 채굴기·봇넷이 재감염용으로 자주 사용합니다.",
     [r"crontab\s+-l[^\n]{0,120}\|\s*crontab\s+-", r"(echo|printf)[^\n]{0,240}>>?\s*\/etc\/cron(tab|\.d\/|\.hourly|\.daily)",
      r"@reboot\s+[^\n]{0,160}(curl|wget|\/tmp\/|\/dev\/shm|nohup|base64)", r"\*\s+\*\s+\*\s+\*\s+\*\s+[^\n]{0,80}(curl|wget)\s[^\n]{0,160}\|\s*(ba)?sh"],
     scopes=ALL, excludeExts=DOCS)
rule("PERSIST-SHELL-RC", "low", "지속성", "셸 시작 파일(.bashrc/.zshrc 등) 수정",
     "터미널을 열 때마다 실행되는 설정 파일에 명령을 덧붙입니다.",
     [r">>\s*[\"']?(~|\$HOME|\$\{HOME\}|\/root|\/home\/\w+)\/\.(bashrc|bash_profile|zshrc|zprofile|profile|bash_login)\b",
      r"(\/etc\/profile\.d\/|\/etc\/bash\.bashrc|\/etc\/zshrc)[^\n]{0,20}$"], scopes=ALL, excludeExts=DOCS, flags="im")
rule("PERSIST-SSH-KEY", "high", "지속성", "SSH 공개키를 몰래 추가 (백도어 계정 접근)",
     "authorized_keys 에 공격자의 키를 추가해 비밀번호 없이 언제든 접속할 수 있게 만듭니다.",
     [r"\b(echo|cat|printf|curl|wget)\b[^\n]{0,400}>>\s*[\"']?\S*\.ssh\/authorized_keys", r"\btee\s+-a\s+[\"']?\S*\.ssh\/authorized_keys", r"echo\s+[\"']?(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+)\s+AAAA[^\n]{0,1000}>>?\s*\S*authorized_keys"],
     scopes=ALL, excludeExts=DOCS)
rule("PERSIST-LDPRELOAD", "high", "지속성", "/etc/ld.so.preload 조작 (루트킷)",
     "모든 프로그램에 공격자의 라이브러리를 강제로 끼워 넣는 루트킷 기법입니다.",
     [r"\/etc\/ld\.so\.preload"], scopes=ALL, excludeExts=DOCS)
rule("PERSIST-SYSTEMD", "low", "지속성", "systemd 서비스 등록",
     "부팅 시 자동 실행되는 서비스를 만듭니다. 서버 설치 스크립트에서도 흔합니다.",
     [r"\/etc\/systemd\/system\/[\w@.\-]+\.(service|timer)", r"systemctl\s+(--now\s+)?enable\b"], match="all", scopes=ALL, excludeExts=DOCS)
rule("PERSIST-MAC-LAUNCH", "medium", "지속성", "macOS LaunchAgent/LaunchDaemon 등록",
     "macOS 로그인·부팅 시 자동 실행 항목을 등록합니다. macOS 악성코드의 가장 흔한 지속성 수단입니다.",
     [r"Library\/(LaunchAgents|LaunchDaemons)\/", r"(launchctl\s+(load|bootstrap|submit|enable)|<key>\s*RunAtLoad\s*<\/key>|\bRunAtLoad\b)"],
     match="all", scopes=["text", "vba", "doc"], excludeExts=DOCS)
rule("PERSIST-MAC-LOGINITEM", "low", "지속성", "macOS 로그인 항목 추가",
     "로그인 시 자동으로 열리는 항목을 추가합니다.",
     [r"make\s+(new\s+)?login\s+item", r"LSSharedFileListInsertItemURL", r"SMLoginItemSetEnabled"], scopes=ALL, excludeExts=DOCS)
rule("PERSIST-GIT-HOOK", "low", "지속성", "Git hook 실행 스크립트",
     "git 명령(commit, checkout 등) 을 실행할 때 자동으로 실행되는 스크립트입니다. 받은 저장소에 들어 있다면 내용을 확인하세요.",
     [r"\S"], paths=r"(^|/)\.git/hooks/[^/.]+$")
rule("PERSIST-VSCODE-TASK", "medium", "공급망", "폴더를 열면 자동 실행되는 VS Code 작업",
     "VS Code 에서 이 폴더를 여는 것만으로 명령이 실행됩니다. 가짜 채용 과제·오픈소스 저장소를 이용한 개발자 대상 공격에 쓰입니다.",
     [r"[\"']runOn[\"']\s*:\s*[\"']folderOpen[\"']"], paths=r"(^|/)\.vscode/tasks\.json$")
rule("PERSIST-VSCODE-TASK-CMD", "high", "공급망", "폴더를 열면 원격 코드를 실행하는 VS Code 작업",
     "VS Code 작업이 폴더를 열 때 외부에서 코드를 받아 실행합니다.",
     [r"[\"']runOn[\"']\s*:\s*[\"']folderOpen[\"']", r"(curl\s|wget\s|node\s+-e|powershell|pwsh|bash\s+-c|\|\s*(ba|z)?sh|https?:\/\/|base64|cmd(\.exe)?\s+\/c|mshta|python3?\s+-c)"],
     match="all", paths=r"(^|/)\.vscode/tasks\.json$")

# ───────────────────────── 방어 회피 ─────────────────────────
rule("EVADE-DEFENDER", "high", "방어 회피", "Windows Defender 비활성화/예외 추가",
     "백신의 실시간 감시를 끄거나 검사 예외 폴더를 추가합니다.",
     [r"Set-MpPreference[^\n]{0,120}-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|IntrusionPreventionSystem|BlockAtFirstSeen|ArchiveScanning)",
      r"Add-MpPreference[^\n]{0,60}-Exclusion(Path|Process|Extension|IpAddress)", r"\bDisableAntiSpyware\b", r"\bDisableRealtimeMonitoring\b",
      r"Windows Defender\\{1,2}Exclusions\\{1,2}(Paths|Processes|Extensions)"],
     scopes=ALL, excludeExts=DOCS)
rule("EVADE-AMSI", "high", "방어 회피", "AMSI(악성 스크립트 검사) 우회",
     "Windows 가 스크립트를 실행 전에 검사하는 AMSI 기능을 무력화하려는 코드입니다.",
     [r"amsi[I]nit[F]ailed", r"Amsi[S]can[B]uffer", r"System\.Management\.Automation\.Ams[i]Utils", r"ams[i]Context", r"\[Ref\]\.Assembly\.GetType\(\s*['\"]System\.Management\.Automation\.['\"]?\s*\+"],
     scopes=ALL, excludeExts=DOCS)
rule("EVADE-ETW", "medium", "방어 회피", "ETW(이벤트 추적) 패치",
     "보안 제품이 사용하는 이벤트 추적 기능을 메모리 패치로 무력화합니다.",
     [r"\b(EtwEventWrite|NtTraceEvent|EtwEventWriteFull)\b", r"(VirtualProtect|WriteProcessMemory|Marshal\]?::Copy|NtProtectVirtualMemory)"], match="all", scopes=ALL)
rule("EVADE-WINLOG", "high", "방어 회피", "Windows 이벤트 로그 삭제",
     "침입 흔적을 지우기 위해 이벤트 로그를 삭제합니다.",
     [r"wevtutil(\.exe)?\s+(cl|clear-log)\b", r"Clear-EventLog\b", r"Remove-EventLog\b", r"wevtutil(\.exe)?\s+sl\s+\S+\s+\/e:false"], scopes=ALL, excludeExts=DOCS)
rule("EVADE-HISTORY", "medium", "방어 회피", "명령 기록·로그 삭제 (흔적 지우기)",
     "셸 히스토리나 시스템 로그를 지워 활동 흔적을 없앱니다.",
     [r"\bunset\s+HISTFILE\b", r"\bHISTFILE=\/dev\/null", r"export\s+HISTSIZE=0\b", r"\bhistory\s+-c\b", r"rm\s+(-[rf]+\s+)?\S*\.(bash|zsh)_history",
      r">\s*\/var\/log\/(wtmp|btmp|lastlog|auth\.log|secure|syslog|messages)\b", r"\bshred\s+[^\n]{0,40}\/var\/log", r"ln\s+-sf?\s+\/dev\/null\s+\S*_history"],
     scopes=ALL, excludeExts=DOCS)
rule("EVADE-FIREWALL", "high", "방어 회피", "방화벽/보안 기능 해제",
     "방화벽이나 SELinux 같은 보안 기능을 끕니다.",
     [r"netsh(\.exe)?\s+(advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable)", r"Set-NetFirewallProfile[^\n]{0,80}-Enabled\s+(\$?False|0)",
      r"\bufw\s+disable\b", r"\bsetenforce\s+0\b", r"systemctl\s+(stop|disable)\s+(firewalld|apparmor|auditd)\b", r"\biptables\s+-F\b[^\n]{0,40};?[^\n]{0,40}iptables\s+-X"],
     scopes=ALL, excludeExts=DOCS)
rule("EVADE-MAC-GATEKEEPER", "high", "방어 회피", "macOS Gatekeeper/SIP 해제",
     "macOS 의 앱 검증·시스템 무결성 보호 기능을 끕니다.",
     [r"spctl\s+--(master|global)-disable", r"csrutil\s+disable", r"defaults\s+write\s+[^\n]{0,80}LSQuarantine\s+-bool\s+(NO|false)"], scopes=ALL, excludeExts=DOCS)
rule("EVADE-MAC-QUARANTINE", "medium", "방어 회피", "macOS 격리 속성 제거",
     "인터넷에서 받은 파일의 격리 표시를 지워 Gatekeeper 경고 없이 실행되게 합니다. macOS 정보 탈취 악성코드 설치 과정에서 흔합니다.",
     [r"xattr\s+(-[a-z]+\s+)*-d\s+(-r\s+)?com\.apple\.quarantine", r"xattr\s+-c?r?c?\s+[\"'\/~$]"], scopes=["text", "vba", "doc"], excludeExts=DOCS)
rule("EVADE-MAC-QUARANTINE-BIN", "low", "방어 회피", "실행 파일 안에 격리 속성 제거 명령",
     "macOS 격리 표시를 지우는 명령이 실행 파일에 들어 있습니다. 앱 업데이트 기능일 수도 있지만 악성 설치 프로그램도 사용합니다.",
     [r"xattr\s+(-[a-z]+\s+)*-d\s+(-r\s+)?com\.apple\.quarantine"], scopes=["strings"])
rule("EVADE-UAC-BYPASS", "high", "권한 상승", "UAC(사용자 계정 컨트롤) 우회",
     "관리자 확인 창 없이 관리자 권한을 얻기 위해 레지스트리 처리기를 가로채는 기법입니다 (fodhelper, eventvwr, sdclt 등).",
     [r"ms-settings\\{1,2}shell\\{1,2}open\\{1,2}command", r"mscfile\\{1,2}shell\\{1,2}open\\{1,2}command",
      r"Folder\\{1,2}shell\\{1,2}open\\{1,2}command", r"exefile\\{1,2}shell\\{1,2}runas\\{1,2}command\\{1,2}isolatedCommand",
      r"Environment\\{1,2}windir[^\n]{0,60}(schtasks|SilentCleanup)"], scopes=ALL, excludeExts=DOCS)
rule("EVADE-AV-KILL", "high", "방어 회피", "보안 프로그램 강제 종료",
     "백신·보안 서비스를 종료하거나 비활성화합니다.",
     [r"taskkill(\.exe)?\s+[^\n]{0,40}\/im\s+[\"']?(MsMpEng|avp|avgnt|ekrn|bdagent|mbam|ccSvcHst|AvastSvc|AvastUI|McShield|SavService|egui|V3Lite|V3L4Tray|ASDSvc|AYAgent|ALYac)",
      r"(Stop-Service|Set-Service)[^\n]{0,40}(WinDefend|Sense|wscsvc|SecurityHealthService|WdNisSvc)", r"sc(\.exe)?\s+(stop|config|delete)\s+(WinDefend|wscsvc|SecurityHealthService|Sense|WdNisSvc|WdBoot|WdFilter)\b"],
     scopes=ALL, excludeExts=DOCS)
rule("EVADE-VM-DETECT", "medium", "방어 회피", "가상머신·분석 도구 탐지",
     "가상머신·샌드박스·분석 도구가 실행 중인지 여러 방법으로 확인합니다. 분석을 피해 실제 사용자 PC 에서만 동작하려는 악성코드의 특징입니다.",
     [r"VBoxService", r"VBoxTray", r"vmtoolsd", r"VMwareTray|VMwareUser", r"SbieDll\.dll", r"wine_get_unix_file_name", r"\bqemu-ga\b", r"cuckoomon",
      r"\bprocmon(64)?\.exe\b", r"\bwireshark\.exe\b", r"\b(x64dbg|x32dbg|ollydbg|ida64|idaq64|idaq|windbg|immunitydebugger)\.exe\b", r"\bprocexp(64)?\.exe\b", r"\bfiddler(\.exe)?\b", r"\bjoeboxserver\b|\bjoeboxcontrol\b"],
     match=4, scopes=TS)

# ───────────────────────── 파괴 / 랜섬웨어 ─────────────────────────
rule("DESTROY-SHADOWCOPY", "critical", "파괴/랜섬웨어", "백업(섀도 복사본)·복구 기능 삭제",
     "윈도우 백업과 복구 기능을 지웁니다. 파일을 암호화하기 직전 랜섬웨어가 거의 항상 실행하는 명령입니다.",
     [r"vssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)", r"wmic(\.exe)?\s+shadowcopy\s+delete", r"Win32_ShadowCopy[^\n]{0,120}(\.Delete\(|Remove-WmiObject|Remove-CimInstance)",
      r"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)", r"bcdedit(\.exe)?\s+[^\n]{0,60}recoveryenabled\s+(no|off|false)", r"bcdedit(\.exe)?\s+[^\n]{0,60}bootstatuspolicy\s+ignoreallfailures"],
     scopes=ALL, excludeExts=DOCS)
rule("DESTROY-RANSOM-NOTE", "high", "파괴/랜섬웨어", "랜섬웨어 협박문",
     "파일이 암호화되었으니 돈을 내라는 협박문의 특징이 여러 개 발견되었습니다.",
     [r"your\s+(important\s+|personal\s+)?(files|data|documents)\s+(have\s+been|are|were)\s+(encrypted|locked|stolen)", r"\bdecrypt(ion|or)?\b[^\n]{0,80}\b(key|tool|software|price|program)\b",
      r"\b(bitcoin|BTC|monero|XMR)\b", r"\.onion\b", r"(do\s+not|don'?t)\s+(try\s+to\s+)?(rename|modify|decrypt|delete)", r"(파일이\s*(모두\s*)?암호화|암호화된\s*파일|복호화\s*(키|툴|프로그램|비용))",
      r"\b(tor\s*browser|torproject\.org)\b", r"\b(restore|recover)[^\n]{0,40}\byour\s+files\b"],
     match=3, scopes=["text", "strings", "doc"], excludeExts=DOCS + [".html", ".htm"])
rule("DESTROY-WIPE", "critical", "파괴/랜섬웨어", "시스템/디스크 전체 삭제 명령",
     "루트 디렉터리·디스크 전체를 지우거나 덮어쓰는 파괴적인 명령입니다.",
     [r"\brm\s+-[a-zA-Z]*(r[a-zA-Z]*f|f[a-zA-Z]*r)[a-zA-Z]*\s+(--no-preserve-root\s+)?\/(\s|$|\*|[\"'])", r"--no-preserve-root",
      r"\bdd\s+if=\/dev\/(zero|u?random)\s+of=\/dev\/(sd[a-z]|nvme\d|hd[a-z]|disk\d|mmcblk\d|xvd[a-z]|vd[a-z])\b", r"\bmkfs(\.\w+)?\s+(-\w+\s+)*\/dev\/(sd[a-z]|nvme\d|hd[a-z])\b",
      r"\bformat(\.com)?\s+[c-z]:\s*\/[qyu]", r"\bcipher(\.exe)?\s+\/w:", r"Remove-Item\s+[^\n]{0,30}[\"']?[cC]:\\{1,2}[\"']?\s+[^\n]{0,20}-Recurse[^\n]{0,20}-Force",
      r"\brd\s+\/s\s+\/q\s+[cC]:\\{1,2}(\s|$|Windows)", r"del\s+(\/[fsq]\s+){2,3}[cC]:\\{1,2}\*"],
     scopes=ALL, excludeExts=DOCS, flags="im")
rule("DESTROY-HOME-WIPE", "high", "파괴/랜섬웨어", "홈 디렉터리 전체 삭제",
     "사용자 홈 폴더 전체를 지우는 명령입니다.", [r"\brm\s+-[a-zA-Z]*(rf|fr)[a-zA-Z]*\s+(~|\$HOME|\$\{HOME\})\/?\*?(\s|$|[\"';])"],
     scopes=ALL, excludeExts=DOCS, flags="im")
rule("DESTROY-FORKBOMB", "high", "파괴/랜섬웨어", "포크 폭탄 (시스템 마비)",
     "프로세스를 무한히 복제해 컴퓨터를 멈추게 합니다.",
     [r"(^|[\s;&|'\"])\:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", r"\bwhile\s*\(?\s*true\s*\)?\s*;?\s*do\s+\$0\s*&"], scopes=ALL, excludeExts=DOCS)
rule("DESTROY-MBR", "high", "파괴/랜섬웨어", "물리 디스크 직접 쓰기 (MBR 덮어쓰기)",
     "디스크의 부트 영역에 직접 접근해 기록합니다. 부팅을 불가능하게 만드는 와이퍼·부트킷의 특징입니다 (디스크 관리 도구도 사용).",
     [r"\\\\\.\\PhysicalDrive\d", r"(WriteFile|\.write\(|Write-Output|FileStream)"], match="all", scopes=ALL, excludeExts=DOCS)

# ───────────────────────── 정보 탈취 ─────────────────────────
rule("STEAL-BROWSER", "high", "정보 탈취", "브라우저 비밀번호·쿠키 탈취",
     "여러 브라우저의 저장된 비밀번호·쿠키 데이터베이스와 암호화 키에 접근합니다. 정보 탈취형 악성코드(스틸러)의 핵심 기능입니다.",
     [r"(Google|BraveSoftware|Microsoft)[\\/]{1,2}(Chrome|Brave-Browser|Edge)[\\/]{1,2}User Data", r"Opera Software[\\/]{1,2}Opera (Stable|GX)", r"Yandex[\\/]{1,2}YandexBrowser",
      r"Mozilla[\\/]{1,2}Firefox[\\/]{1,2}Profiles", r"Application Support\/(Google\/Chrome|BraveSoftware|Microsoft Edge|Firefox)", r"[\"'\\/]Login Data[\"']?", r"\blogins\.json\b|\bkey4\.db\b",
      r"\bencrypted_key\b", r"\bcookies\.sqlite\b|[\\/]Network[\\/]{1,2}Cookies\b", r"CryptUnprotectData|win32crypt|\bDPAPI\b"],
     match=4, scopes=["text"], excludeExts=DOCS)
rule("STEAL-MULTI", "high", "정보 탈취", "여러 종류의 개인정보 수집 (스틸러)",
     "브라우저, 암호화폐 지갑, 메신저, 게임/FTP 계정 등 서로 다른 종류의 민감 정보를 한꺼번에 노립니다. 정보 탈취형 악성코드의 전형입니다.",
     [r"(Login Data|logins\.json|key4\.db|cookies\.sqlite)", r"(wallet\.dat|nkbihfbeogaeaoehlefnkodbefgpgknn|Exodus|Electrum|Atomic Wallet|MetaMask)",
      r"Telegram Desktop[\\/]{1,2}tdata|[\\/]tdata[\\/]", r"discord(canary|ptb)?[\\/]{1,2}Local Storage[\\/]{1,2}leveldb", r"Steam[\\/]{1,2}config|loginusers\.vdf|\bssfn\d",
      r"FileZilla[\\/]{1,2}(recentservers|sitemanager)\.xml", r"(NordVPN|ProtonVPN|OpenVPN Connect)[\\/]", r"\.ssh[\\/]{1,2}id_(rsa|ed25519)|\.aws[\\/]{1,2}credentials"],
     match=3, scopes=TS, excludeExts=DOCS)
rule("STEAL-CRYPTO-WALLET", "high", "정보 탈취", "암호화폐 지갑 탈취",
     "여러 암호화폐 지갑 프로그램·브라우저 확장의 데이터 경로를 노립니다.",
     [r"\bwallet\.dat\b", r"nkbihfbeogaeaoehlefnkodbefgpgknn", r"bfnaelmomeimhlpmgjnjophhpkkoljpa", r"hnfanknocfeofbddgcijnmhnfnkdnaad", r"fhbohimaelbohpjbbldcngcnapndodjp",
      r"egjidjbpglichdcondbcbdnbeeppgdph", r"ibnejdfjmmkpcnlpebklmnkoeoihofec", r"Exodus[\\/]{1,2}exodus\.wallet", r"Electrum[\\/]{1,2}wallets", r"atomic[\\/]{1,2}Local Storage",
      r"Ethereum[\\/]{1,2}keystore", r"\b(Coinomi|Guarda|Jaxx|Armory|Bytecoin)\b[\\/]"],
     match=2, scopes=TS, excludeExts=DOCS)
rule("STEAL-MESSENGER", "medium", "정보 탈취", "메신저·게임 계정 토큰 탈취",
     "디스코드 토큰·텔레그램 세션·스팀 계정 파일 등을 노립니다.",
     [r"Telegram Desktop[\\/]{1,2}tdata", r"discord(canary|ptb)?[\\/]{1,2}Local Storage[\\/]{1,2}leveldb", r"\[\\w-\]\{2[46]\}\\\.\[\\w-\]\{6\}\\\.\[\\w-\]\{(27|38)\}",
      r"mfa\\\.\[\\w-\]\{84\}", r"dQw4w9WgXcQ:", r"Steam[\\/]{1,2}config[\\/]{1,2}loginusers\.vdf", r"FileZilla[\\/]{1,2}recentservers\.xml"],
     match=2, scopes=TS, excludeExts=DOCS)
rule("STEAL-MAC-PASSWORD-PHISH", "high", "정보 탈취", "macOS 가짜 비밀번호 입력창",
     "AppleScript 로 시스템 대화상자를 흉내 내 사용자 비밀번호를 입력받고 검증합니다. AMOS 등 macOS 정보 탈취 악성코드의 전형적인 수법입니다.",
     [r"display\s+dialog\s+[^\n]{0,300}with\s+hidden\s+answer", r"osascript[^\n]{0,200}display\s+dialog[^\n]{0,300}(password|암호|비밀번호)", r"dscl\s+(\.|\/Local\/Default)\s+-authonly"],
     scopes=ALL, excludeExts=DOCS)
rule("STEAL-MAC-KEYCHAIN", "medium", "정보 탈취", "macOS 키체인 접근",
     "키체인에 저장된 비밀번호를 꺼내거나 키체인 파일을 복사합니다 (개발용 스크립트에서도 쓰일 수 있음).",
     [r"security\s+(find-generic-password|find-internet-password|dump-keychain)\b", r"login\.keychain(-db)?\b", r"\bchainbreaker\b"], scopes=ALL, excludeExts=DOCS)
rule("STEAL-MAC-TCC", "high", "권한 상승", "macOS 개인정보 보호(TCC) 데이터베이스 조작",
     "카메라·마이크·파일 접근 권한을 관리하는 TCC 데이터베이스를 직접 수정하려고 합니다.",
     [r"(sqlite3|INSERT|UPDATE|REPLACE)[^\n]{0,160}TCC\.db", r"TCC\.db[^\n]{0,160}(INSERT|UPDATE|REPLACE)\s"], scopes=ALL, excludeExts=DOCS)
rule("STEAL-CREDENTIAL-FILES", "medium", "정보 탈취", "여러 인증 정보 파일 수집",
     "SSH 키·클라우드 자격증명·패스워드 파일 등 민감한 인증 파일 경로를 여러 개 참조합니다.",
     [r"\/etc\/shadow\b", r"\.ssh\/id_(rsa|ed25519|ecdsa|dsa)\b", r"\.aws\/credentials\b", r"\.kube\/config\b", r"\.docker\/config\.json\b", r"\.git-credentials\b",
      r"\.npmrc\b", r"\.pypirc\b", r"\.netrc\b", r"\.config\/gcloud\b", r"\.azure\/(accessTokens|msal_token_cache)", r"\.bash_history\b", r"\.config\/solana\/id\.json|\.ethereum\/keystore"],
     match=4, scopes=TS, excludeExts=DOCS)
rule("STEAL-ENV-EXFIL", "medium", "데이터 유출", "환경 변수(API 키 등) 전체 수집 후 전송",
     "환경 변수 전체를 모아 네트워크로 전송합니다. 악성 npm/PyPI 패키지가 API 키·토큰을 훔치는 대표적인 방법입니다.",
     [r"(JSON\.stringify\(\s*process\.env\s*\)|json\.dumps\(\s*(dict\(\s*)?os\.environ\s*\)?\s*\)|Get-ChildItem\s+env:[^\n]{0,80}\|\s*(ConvertTo-Json|Out-String)|\bprintenv\s*\|\s*(curl|base64|nc)\b|\benv\s*\|\s*curl\b)[\s\S]{0,400}(\bfetch\s*\(|axios\.post|requests\.post|https?\.request\(|XMLHttpRequest|curl\s+[^\n]{0,40}(-d|--data|-F)|urlopen\(|sendBeacon|Invoke-(WebRequest|RestMethod)[^\n]{0,80}-Method\s+Post)", r"(\bfetch\s*\(|axios\.post|requests\.post|https?\.request\(|XMLHttpRequest|curl\s+[^\n]{0,40}(-d|--data|-F)|urlopen\(|sendBeacon|Invoke-(WebRequest|RestMethod)[^\n]{0,80}-Method\s+Post)[\s\S]{0,400}(JSON\.stringify\(\s*process\.env\s*\)|json\.dumps\(\s*(dict\(\s*)?os\.environ\s*\)?\s*\)|Get-ChildItem\s+env:[^\n]{0,80}\|\s*(ConvertTo-Json|Out-String)|\bprintenv\s*\|\s*(curl|base64|nc)\b|\benv\s*\|\s*curl\b)"],
     match="any", scopes=["text"], excludeExts=DOCS)
rule("STEAL-WIN-CRED-DUMP", "critical", "정보 탈취", "Windows 계정 비밀번호 해시 덤프",
     "LSASS 메모리·SAM 레지스트리·도메인 데이터베이스에서 계정 비밀번호(해시)를 빼내는 명령입니다.",
     [r"sekurlsa::", r"lsadump::", r"kerberos::(golden|ptt|list)", r"procdump(64)?(\.exe)?\s+[^\n]{0,40}-ma\s+lsass", r"comsvcs(\.dll)?[^\n]{0,40}MiniDump",
      r"reg(\.exe)?\s+save\s+hklm\\{1,2}(sam|system|security)\b", r"\bntdsutil\b[^\n]{0,60}(ifm|create full)", r"Out-Minidump|Get-ProcessMiniDump"],
     scopes=ALL, excludeExts=DOCS)
rule("STEAL-CLIPBOARD", "high", "정보 탈취", "클립보드 암호화폐 주소 바꿔치기 (클리퍼)",
     "클립보드를 감시하다가 암호화폐 지갑 주소를 공격자의 주소로 바꿔치기합니다.",
     [r"(GetClipboardData|SetClipboardData|clipboard\.(readText|writeText)|pyperclip\.(paste|copy)|Clipboard\.(GetText|SetText)|\bpbpaste\b|Get-Clipboard|Set-Clipboard)",
      r"(\^\(?bc1|\^0x\[a-fA-F0-9\]\{40\}|\[13\]\[a-km-zA-HJ-NP-Z1-9\]|\^\[13\]|\^T\[A-Za-z1-9\]\{33\}|\^4\[0-9AB\])"],
     match="all", scopes=TS)
rule("STEAL-KEYLOGGER", "medium", "키로깅", "키 입력 기록 (키로거)",
     "사용자가 누르는 키를 가로채 기록합니다.",
     [r"from\s+pynput(\.keyboard)?\s+import\s+[^\n]*(Listener|Key)", r"keyboard\.Listener\(\s*on_press", r"\bpyxhook\b|pyHook\.HookManager", r"keyboard\.(on_press|hook)\(\s*\w+\s*\)",
      r"SetWindowsHookEx(A|W)?\s*\(\s*(WH_KEYBOARD_LL|13)\b", r"\[DllImport\([^)]*user32[^)]*\)\][^\n]{0,120}GetAsyncKeyState"],
     scopes=TS, excludeExts=DOCS)
rule("STEAL-WEB-KEYLOGGER", "low", "키로깅", "웹페이지 키 입력 수집 후 외부 전송",
     "웹페이지에서 키 입력을 받아 외부로 보내는 코드가 있습니다. 분석 도구일 수도 있지만 입력값 탈취 스크립트의 형태입니다.",
     [r"addEventListener\(\s*['\"]key(down|press|up)['\"]", r"(navigator\.sendBeacon|new\s+Image\(\)\.src\s*=|\.src\s*=\s*['\"]https?:[^'\"]*\?[^'\"]*['\"]\s*\+)"],
     match="all", exts=[".js", ".html", ".htm", ".php"])
rule("STEAL-SKIMMER", "high", "정보 탈취", "결제 카드 정보 스키머",
     "결제 양식의 카드 번호·CVV 를 읽어 외부 서버로 몰래 보내는 웹 스키머(Magecart 계열) 형태입니다.",
     [r"(cc_?number|card_?number|cardnumber|ccnum|cc-number|card\[number\])", r"\b(cvv2?|cvc|security_?code|card_?code)\b",
      r"(btoa\(|atob\(|JSON\.stringify)", r"(XMLHttpRequest|fetch\(|sendBeacon|new\s+Image\(\)|WebSocket\()", r"(document\.forms|querySelectorAll\(\s*['\"](input|form)|\.onsubmit|addEventListener\(\s*['\"](submit|click|change|blur)['\"])"],
     match="all", exts=[".js", ".html", ".htm", ".php", ".phtml"], maxLength=300000)
rule("STEAL-SCREEN-EXFIL", "medium", "정보 탈취", "화면 캡처 후 외부 전송",
     "화면을 캡처해 메신저 봇·웹훅·메일로 보냅니다.",
     [r"(ImageGrab\.grab|pyautogui\.screenshot|\bmss\(\)\.(grab|shot)|screencapture\s+-x|CopyFromScreen|desktopCapturer)", r"(discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|smtplib|requests\.post|sendDocument|sendPhoto)"],
     match="all", scopes=TS, excludeExts=DOCS)

# ───────────────────────── 데이터 유출 경로 / C2 ─────────────────────────
rule("EXFIL-DISCORD-WEBHOOK", "medium", "데이터 유출", "디스코드 웹훅 주소 포함",
     "정보 탈취 악성코드가 훔친 데이터를 보내는 통로로 매우 자주 쓰입니다 (정상 봇도 사용).",
     [r"discord(app)?\.com\/api\/webhooks\/\d{15,20}\/[\w-]{30,}"], scopes=ALL)
rule("EXFIL-TELEGRAM-BOT", "medium", "데이터 유출", "텔레그램 봇 토큰 포함",
     "텔레그램 봇 API 는 탈취 데이터 전송·원격 명령 채널로 자주 악용됩니다.",
     [r"api\.telegram\.org\/bot\d{6,12}:[\w-]{30,}", r"\b\d{8,12}:AA[\w-]{33}\b"], scopes=ALL)
rule("EXFIL-DROP-SITES", "low", "데이터 유출", "익명 파일 공유·터널링·외부 수집 서비스 주소",
     "익명 업로드, 터널(ngrok 등), 요청 수집 서비스는 데이터 유출이나 C2(명령 서버) 통로로 악용됩니다.",
     [r"(pastebin\.com\/raw|paste\.ee\/r\/|hastebin\.com\/raw|rentry\.(co|org)\/\w+\/raw|transfer\.sh\/|\bfile\.io\/|anonfiles\.com|gofile\.io\/|\b0x0\.st\b|[\w-]+\.ngrok(-free)?\.(io|app|dev)|[\w-]+\.trycloudflare\.com|webhook\.site\/|requestbin\.|[\w-]+\.pipedream\.net|\.interact\.sh|\.oast\.(fun|pro|live|site|online|me)|burpcollaborator\.net|[\w-]+\.serveo\.net|\.loca\.lt\b)"],
     scopes=ALL, excludeExts=DOCS)
rule("EXFIL-TOR", "medium", "C2 통신", "Tor 숨은 서비스(.onion) 주소",
     "추적이 어려운 Tor 네트워크 주소입니다. 랜섬웨어 협상 사이트·C2 서버에 자주 쓰입니다.",
     [r"\b[a-z2-7]{56}\.onion\b", r"\b[a-z2-7]{16}\.onion\b"], scopes=ALL)
rule("C2-DYNAMIC-DNS", "low", "C2 통신", "동적 DNS 도메인",
     "무료 동적 DNS 도메인은 원격 제어 악성코드(RAT) 의 접속 주소로 자주 쓰입니다.",
     [r"\b[\w-]+\.(duckdns\.org|no-ip\.(org|biz|info)|ddns\.net|hopto\.org|zapto\.org|sytes\.net|serveftp\.com|myftp\.(biz|org)|dynu\.net|freedns\.afraid\.org|3utilities\.com|bounceme\.net|servehttp\.com|ddnsking\.com|linkpc\.net)\b"],
     scopes=ALL, excludeExts=DOCS)

# ───────────────────────── 채굴 ─────────────────────────
rule("MINER-CRYPTO", "high", "채굴", "암호화폐 채굴기",
     "컴퓨터 자원을 몰래 써서 암호화폐를 채굴하는 프로그램의 흔적입니다.",
     [r"\bxmrig\b", r"stratum\+(tcp|ssl|tls):\/\/", r"--donate-level", r"\b(pool\.)?(minexmr|supportxmr|moneroocean|nanopool|hashvault|2miners|herominers|unmineable|c3pool|f2pool|nicehash|kryptex)\.(com|org|net|pro|stream|io)\b",
      r"\bcryptonight\b", r"\"algo\"\s*:\s*\"(rx\/0|cn\/r|randomx)\"", r"\b(xmr-stak|ccminer|cpuminer|nbminer|lolminer|phoenixminer|t-rex-miner)\b"],
     scopes=ALL, excludeExts=DOCS)
rule("MINER-WEB", "high", "채굴", "웹 브라우저 채굴 스크립트",
     "웹사이트 방문자의 CPU 로 몰래 암호화폐를 채굴하는 스크립트입니다.",
     [r"coinhive(\.min)?\.js|CoinHive\.(Anonymous|User)|coin-hive\.com|cryptoloot|crypto-loot\.com|webminepool|deepMiner|jsecoin|minero\.cc|coinimp\.com|webmine\.pro|monerominer\.rocks"],
     scopes=["text"])

# ───────────────────────── 웹셸 ─────────────────────────
rule("WEBSHELL-PHP-INPUT", "critical", "웹셸", "웹 요청 값을 그대로 실행하는 PHP 코드 (웹셸)",
     "URL·폼으로 전달된 값을 명령이나 코드로 실행합니다. 서버를 원격 조종하는 웹셸의 핵심 구조입니다.",
     [r"\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|create_function)\s*\(\s*(@?\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|stripslashes\s*\(\s*\$_(GET|POST|REQUEST)|base64_decode\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)|gzinflate\s*\(\s*base64_decode\s*\(\s*\$_)",
      r"`\s*\$_(GET|POST|REQUEST|COOKIE)\[", r"@?\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(\s*@?\$_(GET|POST|REQUEST|COOKIE)",
      r"\$\w+\s*=\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*;\s*@?(eval|assert|system|exec|passthru|shell_exec)\s*\(\s*\$\w+\s*\)"],
     scopes=TS)
rule("WEBSHELL-PHP-OBF", "high", "웹셸", "난독화된 PHP 코드 실행",
     "압축·인코딩된 PHP 코드를 풀어서 실행합니다. 웹셸과 사이트 감염 코드의 전형적인 형태입니다.",
     [r"\beval\s*\(\s*(gzinflate|gzuncompress|gzdecode|str_rot13|base64_decode|hex2bin|strrev|convert_uudecode|urldecode|rawurldecode)\s*\(",
      r"preg_replace\s*\(\s*['\"]([^\w\s])[^'\"]{0,200}\1[imsx]*e[imsx]*['\"]", r"\bassert\s*\(\s*(base64_decode|str_rot13|gzinflate)\s*\(",
      r"(\$\w+\s*=\s*['\"](as|ass|asse|eva|ev|sys|syst|bas|base64_|gzin)['\"]\s*\.\s*['\"][^'\"]{1,12}['\"]\s*;)"],
     scopes=TS)
rule("WEBSHELL-KNOWN", "high", "웹셸", "알려진 웹셸 이름",
     "유명한 웹셸·해킹 패널의 고유 이름이 들어 있습니다.",
     [r"\b(c99shell|r57shell|b374k|FilesMan|WSOsetcookie|IndoXploit|phpspy|Weevely|AK-74 Security|NGHshell|PHPJackal|Uname:.{0,40}Safe mode)\b"], scopes=TS)
rule("WEBSHELL-JSP", "critical", "웹셸", "JSP 웹셸",
     "웹 요청 값을 운영체제 명령으로 실행합니다.",
     [r"Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter\(", r"ProcessBuilder\([^)]{0,80}request\.getParameter", r"\.exec\(\s*request\.getParameter\(",
      r"defineClass\([^)]{0,200}\)[^\n]{0,200}(request\.getReader|request\.getParameter)"], scopes=TS)
rule("WEBSHELL-ASP", "critical", "웹셸", "ASP/ASPX 웹셸",
     "웹 요청 값을 코드나 명령으로 실행합니다.",
     [r"Process\.Start\([^)]{0,120}Request(\.(Form|QueryString|Item|Params))?\s*\[", r"\beval\s*\(\s*Request(\.Item)?\s*\[", r"\bExecute(Global)?\s*\(?\s*Request(\.Form|\.QueryString)?\s*\(",
      r"<%@\s*Page\s+Language\s*=\s*[\"']Jscript[\"'][^%]*%>\s*<%\s*eval\("], scopes=TS)

# ───────────────────────── 공급망 (개발 프로젝트) ─────────────────────────
rule("SUPPLY-NPM-INSTALL-SCRIPT", "high", "공급망", "npm 설치 시 원격 코드 실행",
     "패키지를 설치하는 순간 자동 실행되는 스크립트가 외부에서 코드를 받거나 셸 명령을 실행합니다. 악성 npm 패키지의 대표적인 수법입니다.",
     [r"\"(preinstall|install|postinstall|preuninstall|prepare)\"\s*:\s*\"[^\"]*(curl\s|wget\s|\|\s*(ba|z)?sh\b|powershell|pwsh|bash\s+-c|base64|https?:\/\/|\bnc\s|mshta|certutil)"],
     paths=r"(^|/)package\.json$")
rule("SUPPLY-PY-SETUP", "medium", "공급망", "setup.py 가 설치 중 네트워크 접속 후 명령 실행",
     "파이썬 패키지 설치 과정에서 인터넷에 접속하고 명령을 실행합니다. 악성 PyPI 패키지에서 흔한 구조입니다.",
     [r"(urllib\.request|urlopen|requests\.(get|post)|socket\.socket|http\.client|httpx\.)", r"(os\.system|subprocess\.|\bexec\(|\beval\(|os\.popen)"],
     match="all", paths=r"(^|/)setup\.py$")
rule("SUPPLY-PY-PTH", "high", "공급망", "파이썬 시작 시 자동 실행되는 .pth 코드",
     ".pth 파일의 import 줄은 파이썬이 실행될 때마다 자동 실행됩니다. 여기에 디코딩·네트워크·실행 코드가 있으면 매우 위험합니다.",
     [r"(^|\n)\s*import\s", r"(exec\(|eval\(|b64decode|urlopen|urllib|subprocess|socket|os\.system|marshal|zlib|requests)"], match="all", exts=[".pth"])
rule("SUPPLY-GH-PWN-REQUEST", "high", "공급망", "위험한 GitHub Actions 워크플로 (pwn request)",
     "외부 PR 의 코드를 저장소 비밀값 권한으로 실행할 수 있는 구성입니다. CI 를 통한 공급망 공격에 악용됩니다.",
     [r"\bpull_request_target\b", r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)"], match="all", paths=r"\.github/workflows/[^/]+\.ya?ml$")
rule("SUPPLY-GH-SECRETS-DUMP", "high", "공급망", "GitHub Actions 비밀값 전체 출력/전송",
     "워크플로가 저장소의 모든 비밀값(secrets) 을 한꺼번에 꺼냅니다. 비밀값 탈취 공격에서 쓰이는 형태입니다.",
     [r"toJSON\(\s*secrets\s*\)"], paths=r"\.github/workflows/[^/]+\.ya?ml$")
rule("SUPPLY-GH-INJECTION", "medium", "공급망", "GitHub Actions 스크립트 인젝션 위험",
     "이슈·PR 제목/본문 같은 외부 입력을 run 명령에 그대로 넣고 있어, 공격자가 명령을 끼워 넣을 수 있습니다.",
     [r"run:[^\n]*\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|discussion)\.(title|body|head\.ref|message)"],
     paths=r"\.github/workflows/[^/]+\.ya?ml$")

# ───────────────────────── 숨겨진 코드 / 위장 ─────────────────────────
rule("HIDDEN-BIDI", "high", "위장", "소스코드 안의 양방향 제어 문자 (Trojan Source)",
     "눈에 보이는 코드와 실제 실행되는 코드를 다르게 만드는 유니코드 제어 문자입니다 (CVE-2021-42574).",
     [r"[\u202A-\u202E\u2066-\u2069]"], flags="", exts=CODE, maxLength=400000)
rule("HIDDEN-INVISIBLE-CODE", "high", "위장", "보이지 않는 유니코드 문자로 숨긴 코드",
     "화면에 보이지 않는 유니코드 문자(변형 선택자·태그 문자 등) 가 대량으로 들어 있습니다. 편집기에서 빈칸처럼 보이는 곳에 악성 코드를 숨기는 최신 공급망 공격 수법입니다.",
     [r"(\uDB40[\uDC00-\uDDEF]){8,}", r"[\uFE00-\uFE0F]{8,}", r"[\u200B\u200C\u200D\u2060\u3164\u115F\u1160]{12,}"], flags="", exts=CODE + [".json", ".html", ".htm"])
rule("HIDDEN-ZEROWIDTH", "low", "위장", "소스코드 안의 폭 없는 문자",
     "보이지 않는 문자(제로폭 공백 등) 가 코드에 들어 있습니다. 변수 이름을 똑같아 보이게 위장할 수 있습니다.",
     [r"[\u200B\u200C\u200D\u2060\u3164]"], flags="", exts=CODE)
rule("HIDDEN-IFRAME", "medium", "위장", "숨겨진 iframe",
     "크기가 0 이거나 보이지 않게 설정된 iframe 으로 다른 사이트를 몰래 불러옵니다 (드라이브 바이 다운로드·광고 사기).",
     [r"<iframe[^>]{0,300}(width\s*=\s*[\"']?0[\"'\s>]|height\s*=\s*[\"']?0[\"'\s>]|display\s*:\s*none|visibility\s*:\s*hidden)[^>]{0,300}src\s*=\s*[\"']?https?:",
      r"<iframe[^>]{0,300}src\s*=\s*[\"']?https?:[^>]{0,300}(width\s*=\s*[\"']?0[\"'\s>]|height\s*=\s*[\"']?0[\"'\s>]|display\s*:\s*none|visibility\s*:\s*hidden)"],
     exts=[".html", ".htm", ".php", ".js", ".svg", ".asp", ".aspx", ".jsp"])
rule("HTML-SMUGGLING", "high", "다운로드/실행", "HTML 스머글링 (페이지 안에서 파일 생성)",
     "웹페이지 안에 숨긴 데이터로 파일을 만들어 자동 다운로드시킵니다. 메일 첨부 HTML 로 보안 장비를 우회해 악성코드를 전달하는 수법입니다.",
     [r"(msSaveOrOpenBlob|URL\.createObjectURL|createObjectURL)", r"(\.download\s*=|setAttribute\(\s*['\"]download['\"])", r"(atob\s*\(|Uint8Array|charCodeAt)", r"[A-Za-z0-9+/]{2000,}"],
     match="all", exts=[".html", ".htm", ".svg", ".shtml", ".xhtml", ".js"])
rule("SVG-SCRIPT", "medium", "스크립트", "SVG 이미지 안의 스크립트",
     "이미지 파일(SVG) 안에 자바스크립트가 들어 있습니다. 피싱 메일 첨부 SVG 에서 리디렉션·악성 다운로드에 쓰입니다.",
     [r"<script[\s>]|\bon(load|click|mouseover|error)\s*=\s*[\"']|javascript:"], exts=[".svg"])
rule("REDIRECT-OBF", "medium", "피싱", "난독화된 자동 리디렉션",
     "인코딩된 주소로 즉시 다른 사이트로 이동시킵니다. 피싱·악성 사이트로 보내는 첨부 파일에서 흔합니다.",
     [r"(window|document|top|self)\.location(\.href)?\s*=\s*(atob|unescape|decodeURIComponent)\s*\(", r"location\.(replace|assign)\s*\(\s*(atob|unescape|decodeURIComponent)\s*\("],
     exts=[".html", ".htm", ".svg", ".js", ".shtml"])
rule("SCF-URL-NTLM", "medium", "정보 탈취", "원격 아이콘/주소로 NTLM 해시 유출",
     "폴더를 여는 것만으로 원격 서버에 접속해 Windows 로그인 해시를 넘겨줄 수 있는 설정입니다.",
     [r"(IconFile|IconResource|URL|ImageResource)\s*=\s*\\\\[\w.\-]+\\", r"(IconFile|URL)\s*=\s*file:\/\/[^\n]{0,4}[\w.\-]+\/"],
     exts=[".scf", ".url", ".library-ms", ".searchconnector-ms", ".ini", ".lnk"])
rule("DESKTOP-ENTRY-EXEC", "medium", "위장", "Linux 바로가기(.desktop) 가 원격 코드 실행",
     ".desktop 파일이 문서처럼 보이지만 실행하면 외부에서 코드를 받아 실행합니다.",
     [r"Exec\s*=[^\n]{0,300}(curl|wget|base64|\|\s*(ba)?sh|python3?\s+-c|\/dev\/tcp)"], exts=[".desktop"])

# ───────────────────────── 해킹 도구 / 악성코드 패밀리 ─────────────────────────
rule("TOOL-MIMIKATZ", "critical", "해킹 도구", "Mimikatz (계정 비밀번호 탈취 도구)",
     "윈도우 메모리에서 비밀번호와 인증 정보를 빼내는 유명한 해킹 도구입니다.",
     [r"\bmimikatz\b", r"gentilkiwi", r"Invoke-Mimikatz", r"\bmimilib\b", r"\bmimidrv\b"], scopes=ALL, excludeExts=DOCS)
rule("TOOL-COBALTSTRIKE", "critical", "해킹 도구", "Cobalt Strike 비컨",
     "실제 공격 그룹이 가장 많이 사용하는 원격 제어(C2) 도구의 흔적입니다.",
     [r"\bbeacon(\.x64)?\.dll\b", r"%s as %s\\%s: %d", r"\\\\\.\\pipe\\(MSSE-\d+-server|postex_|status_\d|msagent_)", r"\bcobaltstrike\b", r"ReflectiveLoader@\d"],
     scopes=ALL, excludeExts=DOCS)
rule("TOOL-REFLECTIVE-LOADER", "high", "코드 인젝션", "리플렉티브 DLL 로더",
     "디스크에 파일을 남기지 않고 메모리에서 DLL 을 실행하는 기법입니다. 침투 도구·악성코드에서 흔합니다.",
     [r"\bReflectiveLoader\b", r"\b_ReflectiveLoader@", r"\bsRDI\b|ConvertToShellcode"], scopes=["strings", "text"], excludeExts=DOCS)
rule("TOOL-METASPLOIT", "high", "해킹 도구", "Metasploit / Meterpreter",
     "침투 테스트 프레임워크 Metasploit 으로 생성된 페이로드의 흔적입니다. 본인이 테스트 중이 아니라면 공격 도구입니다.",
     [r"\bmeterpreter\b", r"\bmetsrv\b", r"\bmsfvenom\b", r"\bmsfpayload\b", r"PAYLOAD_UUID", r"\bstdapi_(sys|fs|net)_"], scopes=ALL, excludeExts=DOCS)
rule("TOOL-OFFENSIVE", "high", "해킹 도구", "공격/침투 도구",
     "권한 상승·계정 탈취·내부망 이동에 쓰이는 침투 도구입니다. 보안 담당자가 설치한 것이 아니라면 침해 흔적일 수 있습니다.",
     [r"Invoke-(Shellcode|ReflectivePEInjection|DllInjection|TokenManipulation|Kerberoast|BloodHound|PowerShellTcp|Inveigh|SMBExec|WMIExec|ACLScanner|ShareFinder|UserHunter|PSInject|NinjaCopy|CredentialInjection)\b",
      r"\bPowerView\.ps1\b|\bPowerUp\.ps1\b|\bGet-GPPPassword\b", r"\bSharpHound\b", r"\bRubeus\b", r"\bSeatbelt\.exe\b|\bSharpUp\b", r"\bLaZagne\b", r"\bCertify\.exe\b",
      r"\bsecretsdump(\.py)?\b", r"\b(psexec|wmiexec|smbexec|atexec|dcomexec)\.py\b", r"\bkerbrute\b", r"\bnanodump\b", r"\bpypykatz\b", r"\b(crackmapexec|netexec)\b",
      r"\bResponder\.py\b", r"\bchisel\s+(server|client)\b", r"\bligolo(-ng)?\b", r"\bPEASS-ng\b|\b(lin|win)peas(\.sh|\.exe)?\b"],
     scopes=ALL, excludeExts=DOCS)
rule("MALWARE-FAMILY", "high", "악성코드 패밀리", "알려진 악성코드 이름",
     "원격 제어 악성코드(RAT)·정보 탈취 악성코드의 고유 이름이나 내부 식별자가 들어 있습니다.",
     [r"\b(njRAT|DarkComet|QuasarRAT|Quasar\.Client|Quasar\.Common|AsyncRAT|AsyncClient\.|NanoCore|Remcos|DCRat|XWorm|AgentTesla|Agent\s+Tesla|RedLine\s*Stealer|LummaC2|Lumma\s*Stealer|StealC|Vidar\s*Stealer|Raccoon\s*Stealer|Atomic\s*(macOS\s*)?Stealer|AMOS\s*Stealer|Formbook|SnakeKeylogger|Snake\s*Keylogger|WarzoneRAT|AveMaria|NetWire|Gh0st\s*RAT|PlugX|BlackShades|Orcus\s*RAT|VenomRAT|XenoRAT|SpyNote|Cerberus\s*Banker|Hydra\s*Banker)\b",
      r"\bsliverpb\b|github\.com\/bishopfox\/sliver", r"\bHavoc\s*C2\b|\bdemon\.x64\b", r"\bBruteRatel\b|\bbadger_x64\b", r"\bMythic\s*C2\b|\bApollo\.exe\b"],
     scopes=ALL, excludeExts=DOCS)

# ───────────────────────── 익스플로잇 / 권한 상승 ─────────────────────────
rule("EXPLOIT-LOG4SHELL", "high", "익스플로잇", "Log4Shell 공격 문자열",
     "Log4j 취약점(CVE-2021-44228) 을 노리는 JNDI 조회 문자열입니다.",
     [r"\$\{jndi:(ldap|ldaps|rmi|dns|iiop|http|nis|nds|corba)s?:\/\/", r"\$\{\$\{(::-j|lower:j|upper:j)", r"\$\{(lower|upper|::-)[^}]{0,10}\}\$\{(lower|upper|::-)[^}]{0,10}\}[^\n]{0,40}:\/\/"],
     scopes=ALL, excludeExts=DOCS)
rule("EXPLOIT-PDF-JS", "high", "익스플로잇", "PDF 자바스크립트 취약점 공격 함수",
     "과거 Adobe Reader 취약점 공격에 쓰인 함수나 첨부 파일 자동 실행 코드입니다.",
     [r"util\.printf\s*\(\s*['\"]%45000f", r"Collab\.(getIcon|collectEmailInfo)", r"media\.newPlayer\s*\(\s*null", r"spell\.customDictionaryOpen",
      r"exportDataObject\s*\([^)]{0,200}nLaunch\s*:\s*[12]", r"app\.launchURL\s*\(", r"getAnnots\s*\(\s*\{\s*nPage"], scopes=["doc", "text"])
rule("EXPLOIT-LINUX-PRIVESC", "high", "권한 상승", "Linux 권한 상승/백도어 계정",
     "setuid 셸, UID 0 계정 추가, sudoers 변조 등 관리자 권한을 몰래 얻는 명령입니다.",
     [r"chmod\s+(u\+s|\+s|[42][0-7]{3})\s+\S*\/(bash|sh|dash|zsh|python[\d.]*|perl|find|vim?|cp|env)\b", r"\bpkexec\b[^\n]{0,60}(GCONV_PATH|CHARSET)",
      r"useradd\s+[^\n]{0,80}-o\s+(-\w+\s+\S+\s+)*-u\s*0\b", r"(echo|printf)\s+[^\n]{0,120}:0:0:[^\n]{0,60}>>\s*\/etc\/passwd", r"\b(dirtycow|dirty_?pipe|overlayfs)\b[^\n]{0,40}(exploit|poc)",
      r"(echo|printf)[^\n]{0,120}NOPASSWD:\s*ALL[^\n]{0,40}>>\s*\/etc\/sudoers"],
     scopes=ALL, excludeExts=DOCS)
rule("ACCOUNT-ADD-ADMIN", "high", "권한 상승", "관리자 계정 몰래 추가",
     "새 사용자를 만들고 관리자 그룹에 넣습니다. 침입자가 다시 들어오기 위한 백도어 계정일 수 있습니다.",
     [r"net(\.exe)?\s+user\s+\S+\s+\S+\s+\/add\b", r"net(\.exe)?\s+localgroup\s+[\"']?(administrators|Remote Desktop Users|관리자|Administradores)[\"']?\s+\S+\s+\/add",
      r"Add-LocalGroupMember\s+[^\n]{0,60}(Administrators|관리자)", r"dscl\s+\.\s+-append\s+\/Groups\/admin\s+GroupMembership"],
     scopes=ALL, excludeExts=DOCS)
rule("REMOTE-RDP-ENABLE", "medium", "원격제어", "원격 데스크톱 강제 활성화",
     "원격 데스크톱(RDP) 을 켜고 방화벽을 열어 외부 접속을 허용합니다.",
     [r"fDenyTSConnections[^\n]{0,60}(\/d\s+0|-Value\s+0|=\s*0)", r"netsh[^\n]{0,80}firewall[^\n]{0,80}(3389|remote\s*desktop)"], scopes=ALL, excludeExts=DOCS)
rule("RECON-COMMANDS", "medium", "정찰", "시스템·네트워크 정찰 명령 다수",
     "사용자·권한·네트워크·도메인 정보를 수집하는 명령이 여러 개 있습니다. 침입 직후 공격자가 실행하는 전형적인 정찰 단계입니다.",
     [r"\bwhoami\s*\/(all|priv|groups)", r"\bnet(\.exe)?\s+(user|group|localgroup)\s+[^\n]{0,40}\/domain", r"\bnltest(\.exe)?\s+\/(dclist|domain_trusts|dsgetdc)", r"\bsysteminfo\b",
      r"\bipconfig\s+\/all\b", r"\btasklist(\.exe)?\s+\/(v|svc)\b", r"\barp\s+-a\b", r"\bnetstat\s+-an?o?\b", r"\bGet-AD(User|Computer|Group)\b", r"\bquery\s+(user|session)\b",
      r"\bcmdkey\s+\/list\b", r"\bnet\s+view\b", r"Get-WmiObject\s+(-Class\s+)?(Win32_ComputerSystem|AntiVirusProduct)", r"SELECT\s+\*\s+FROM\s+AntiVirusProduct"],
     match=4, scopes=ALL, excludeExts=DOCS)

# ───────────────────────── VBA 매크로 ─────────────────────────
VBA_AUTO = r"\b(Auto_?Open|AutoExec|AutoNew|AutoClose|Auto_Close|Document_(Open|Close|New|ContentControlOnEnter)|DocumentOpen|DocumentBeforeClose|Workbook_(Open|Activate|BeforeClose|Deactivate|WindowActivate)|Worksheet_(Activate|Change|Calculate|SelectionChange|FollowHyperlink)|InkPicture\d*_Painted|Frame\d*_Layout|MultiPage\d*_Layout|\w+_(Painted|GotFocus|LostFocus|MouseMove|Layout))\b"
rule("VBA-AUTOEXEC", "medium", "매크로", "문서를 열 때 자동 실행되는 매크로",
     "문서를 열거나 닫을 때 사용자 동작 없이 실행되는 매크로 함수가 있습니다.", [VBA_AUTO], scopes=["vba"])
rule("VBA-SHELL", "high", "매크로", "매크로가 시스템 명령 실행",
     "매크로에서 외부 프로그램이나 셸 명령을 실행합니다.",
     [r"\bShell\s*[\(\s]\s*[\w\"(&]", r"WScript\.Shell", r"Shell\.Application", r"\.ShellExecute\b", r"\bCreateProcess[AW]?\b", r"\bMacScript\b", r"\bWin32_Process\b", r"\.Exec\s*\(", r"\bAppleScriptTask\b"],
     scopes=["vba"])
rule("VBA-DOWNLOAD", "high", "매크로", "매크로가 인터넷에서 파일 다운로드",
     "매크로에서 웹 요청 개체나 다운로드 함수를 사용합니다.",
     [r"MSXML2\.(Server)?XMLHTTP", r"Microsoft\.XMLHTTP", r"WinHttp\.WinHttpRequest", r"URLDownloadToFile[AW]?", r"InternetExplorer\.Application", r"Net\.WebClient", r"\bXMLHTTP\b"],
     scopes=["vba"])
rule("VBA-WRITE-FILE", "medium", "매크로", "매크로가 파일을 만들거나 기록",
     "매크로가 디스크에 파일을 씁니다. 다운로드한 악성 파일을 저장할 때 쓰입니다.",
     [r"ADODB\.Stream", r"\.SaveToFile\b", r"\bOpen\s+[^\n]{0,120}\s+For\s+(Binary|Output|Append)\s+(Access\s+Write\s+)?As\b", r"\.CreateTextFile\s*\("], scopes=["vba"])
rule("VBA-WIN32-API", "critical", "매크로", "매크로가 메모리에서 쉘코드 실행",
     "매크로가 Windows API 를 직접 불러 메모리를 할당하고 코드를 실행합니다. 백신을 피해 악성코드를 메모리에서 바로 실행하는 수법입니다.",
     [r"Declare\s+(PtrSafe\s+)?(Function|Sub)\s+\w+\s+Lib\s+[\"'](kernel32|ntdll)", r"\b(VirtualAlloc(Ex)?|RtlMoveMemory|CreateThread|WriteProcessMemory|CreateRemoteThread|EnumSystemCodePages|EnumSystemLocales[AW]?|EnumDateFormats[AW]?|CallWindowProc[AW]?|NtAllocateVirtualMemory|EnumTimeFormats[AW]?)\b"],
     match="all", scopes=["vba"])
rule("VBA-AUTO-DOWNLOAD-EXEC", "critical", "매크로", "열면 자동으로 내려받아 실행하는 매크로 (다운로더)",
     "자동 실행 + 다운로드 + 명령 실행이 모두 들어 있습니다. 악성 문서(매크로 다운로더) 의 전형적인 구성입니다.",
     [VBA_AUTO, r"(MSXML2|XMLHTTP|URLDownloadToFile|WinHttp|Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|bitsadmin|certutil|https?:\/\/)",
      r"(\bShell\b|WScript\.Shell|ShellExecute|Win32_Process|CreateProcess|powershell|cmd(\.exe)?\s*\/[ck]|mshta|rundll32|regsvr32|\.Exec\s*\()"],
     match="all", scopes=["vba"])
rule("VBA-LOLBIN", "high", "매크로", "매크로 안에 명령 해석기/시스템 도구 이름",
     "매크로 코드에 PowerShell·cmd·mshta 같은 실행 도구 이름이 들어 있습니다.",
     [r"\b(powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|msiexec|schtasks)\b", r"\bcmd(\.exe)?\s*\/[ck]\b"], scopes=["vba"])
rule("VBA-ENVIRON", "low", "매크로", "매크로가 임시/사용자 폴더 경로 사용",
     "TEMP·APPDATA 같은 폴더 경로를 가져옵니다. 드로퍼가 파일을 떨어뜨릴 위치를 정할 때 흔히 쓰입니다.",
     [r"Environ\$?\s*\(\s*[\"'](TEMP|TMP|APPDATA|USERPROFILE|PUBLIC|ProgramData|LOCALAPPDATA)[\"']"], scopes=["vba"])
rule("VBA-STRREVERSE", "low", "난독화", "매크로 문자열 뒤집기/분할 난독화",
     "StrReverse·Replace·Split 등으로 문자열을 숨깁니다.", [r"\bStrReverse\s*\(", r"\bCallByName\s*\("], scopes=["vba"])


def validate():
    """정규식을 파이썬으로 한번 컴파일해서 명백한 오류를 거른다 (JS 와 문법이 대부분 같음)."""
    errors = []
    ids = set()
    for r in R:
        if r["id"] in ids:
            errors.append(f"중복 id: {r['id']}")
        ids.add(r["id"])
        for p in r["patterns"]:
            src = p if isinstance(p, str) else p["re"]
            py = re.sub(r"\\u([0-9A-Fa-f]{4})", lambda m: "\\u" + m.group(1), src)
            try:
                re.compile(py)
            except re.error as e:
                # 대리 쌍(\uDB40..) 같은 JS 전용 표현은 파이썬에서 실패할 수 있어 경고만
                if "DB40" not in src:
                    errors.append(f"{r['id']}: {e} :: {src}")
    return errors


if __name__ == "__main__":
    errs = validate()
    if errs:
        print("\n".join(errs))
        raise SystemExit(1)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = os.path.join(root, "data", "rules.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    doc = {
        "name": "Web Virus Detector 기본 규칙",
        "version": datetime.date.today().isoformat(),
        "count": len(R),
        "rules": R,
    }
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    print(f"{len(R)} rules -> {out}")
