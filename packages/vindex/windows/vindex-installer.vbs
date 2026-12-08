' Vindex agent installer: install-code custom actions.
' Copyright (C) Viktrix Cyber Limited. GPLv2, as the Wazuh agent it ships with.
'
' An install code is created in the Vindex console (Endpoints > Add a device). It carries the
' tenant's enrolment settings so a customer only pastes one value. Format and fields are in
' packages/vindex/docs/install-code.md:
'     VDX1.<base64url(UTF-8 query string)>   e.g. m=agents.example.com&g=tenant_acme&x=1767225600
'
' Explicit VINDEX_* properties always win; the code only fills properties that are empty.

Option Explicit

Const ERROR_SUCCESS = 1
Const ERROR_INSTALL_FAILURE = 3

' Pure VBScript (no COM objects): the payload is a percent-encoded ASCII query string.
Private Function Base64UrlDecode(ByVal s)
    Const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    Dim i, c, v, bits, nbits, b, out
    s = Replace(Replace(s, "+", "-"), "/", "_")
    Do While Right(s, 1) = "="
        s = Left(s, Len(s) - 1)
    Loop
    If Len(s) = 0 Or Len(s) Mod 4 = 1 Then Err.Raise vbObjectError + 1, , "bad length"
    bits = 0
    nbits = 0
    out = ""
    For i = 1 To Len(s)
        c = Mid(s, i, 1)
        v = InStr(1, ALPHA, c, vbBinaryCompare) - 1
        If v < 0 Then Err.Raise vbObjectError + 2, , "bad character"
        bits = bits * 64 + v
        nbits = nbits + 6
        If nbits >= 8 Then
            nbits = nbits - 8
            b = Int(bits / (2 ^ nbits))
            bits = bits - b * (2 ^ nbits)
            If b < 32 Or b > 126 Then Err.Raise vbObjectError + 3, , "not ASCII"
            out = out & Chr(b)
        End If
    Next
    Base64UrlDecode = out
End Function

' Percent-decoding limited to printable ASCII, matching the install-code contract.
Private Function PercentDecode(ByVal s)
    Dim i, c, b, out
    out = ""
    i = 1
    Do While i <= Len(s)
        c = Mid(s, i, 1)
        If c = "%" Then
            If i + 2 > Len(s) Then Err.Raise vbObjectError + 4, , "bad escape"
            b = CLng("&H" & Mid(s, i + 1, 2))
            If b < 32 Or b > 126 Then Err.Raise vbObjectError + 5, , "not printable ASCII"
            out = out & Chr(b)
            i = i + 3
        ElseIf c = "+" Then
            out = out & " "
            i = i + 1
        Else
            out = out & c
            i = i + 1
        End If
    Loop
    PercentDecode = out
End Function

' Seconds since 1970-01-01 UTC, or -1 when the clock cannot be read.
Private Function UnixNowUtc()
    Dim wmi, item, bias
    UnixNowUtc = -1
    On Error Resume Next
    Set wmi = GetObject("winmgmts:\\.\root\cimv2")
    For Each item In wmi.ExecQuery("SELECT * FROM Win32_UTCTime")
        UnixNowUtc = DateDiff("s", DateSerial(1970, 1, 1), DateSerial(item.Year, item.Month, item.Day) + _
            TimeSerial(item.Hour, item.Minute, item.Second))
    Next
    If UnixNowUtc < 0 Then
        Err.Clear
        ' Local time + ActiveTimeBias (minutes) = UTC.
        bias = CreateObject("WScript.Shell").RegRead( _
            "HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation\ActiveTimeBias")
        If Err.Number = 0 Then UnixNowUtc = DateDiff("s", DateSerial(1970, 1, 1), Now) + CLng(bias) * 60
    End If
    Err.Clear
    On Error GoTo 0
End Function

' A comma-separated list of hosts, at most 512 characters and maxItems items (0 = no limit). Each
' item is a host name or IP address, or one bracketed IPv6 address such as [2001:db8::1]. An empty
' item ("host,", ",host", "a,,b") is refused: it would become an empty <address> and the agent
' would not start.
Private Function ValidHostList(ByVal v, ByVal maxItems)
    Dim re, items, i
    ValidHostList = False
    If Len(v) < 1 Or Len(v) > 512 Then Exit Function
    items = Split(v, ",")
    If UBound(items) < 0 Then Exit Function
    If maxItems > 0 And UBound(items) + 1 > maxItems Then Exit Function
    Set re = New RegExp
    re.Pattern = "^([A-Za-z0-9.:\-]{1,255}|\[[0-9A-Fa-f:.]{2,45}\])$"
    For i = 0 To UBound(items)
        If Not re.Test(items(i)) Then Exit Function
    Next
    ValidHostList = True
End Function

' Values must be plain host names, group names or numbers: they are written into ossec.conf.
' m is a manager list; r (enrolment server) is exactly one host.
Private Function SafeValue(ByVal key, ByVal v)
    Dim re
    Set re = New RegExp
    Select Case key
        Case "p", "rp", "x"
            re.Pattern = "^[0-9]{1,10}$"
        Case "m"
            SafeValue = ValidHostList(v, 0)
            Exit Function
        Case "r"
            SafeValue = ValidHostList(v, 1)
            Exit Function
        Case "g"
            re.Pattern = "^[A-Za-z0-9_.\-,]{1,255}$"
        Case "k"
            re.Pattern = "^[ !#-%'-;=?-~]{1,128}$" ' printable ASCII except " & < >
        Case Else
            SafeValue = True
            Exit Function
    End Select
    SafeValue = re.Test(v)
End Function

Private Sub LogInfo(ByVal msg)
    Dim rec
    Set rec = Session.Installer.CreateRecord(0)
    rec.StringData(0) = "Vindex: " & msg
    Session.Message &H04000000, rec ' INSTALLMESSAGE_INFO
End Sub

Private Sub SetIfEmpty(ByVal prop, ByVal v)
    If Session.Property(prop) = "" And v <> "" Then Session.Property(prop) = v
End Sub

' Immediate custom action (UI and execute sequences). Sets VINDEX_CODE_VALID to "1" or "0" and
' VINDEX_CODE_ERROR to a message the dialog can show. Fails the install only in the execute
' sequence, so a typo in the dialog returns the user to the field instead of aborting.
Function DecodeInstallCode()
    Dim code, payload, pairs, pair, i, kv, key, val, fields, failInstall, firstManager
    DecodeInstallCode = ERROR_SUCCESS
    failInstall = (Session.Property("VINDEX_IN_EXECUTE") = "1")
    Session.Property("VINDEX_CODE_VALID") = "0"
    code = Trim(Session.Property("INSTALL_CODE"))
    If code = "" Then
        Session.Property("VINDEX_CODE_ERROR") = "Enter the install code from the Vindex console."
        Exit Function
    End If
    If Left(code, 5) <> "VDX1." Then
        Session.Property("VINDEX_CODE_ERROR") = "This is not a Vindex install code. Copy it again from the console."
        LogInfo Session.Property("VINDEX_CODE_ERROR")
        If failInstall Then DecodeInstallCode = ERROR_INSTALL_FAILURE
        Exit Function
    End If

    On Error Resume Next
    payload = Base64UrlDecode(Mid(code, 6))
    If Err.Number <> 0 Then
        Err.Clear
        On Error GoTo 0
        Session.Property("VINDEX_CODE_ERROR") = "The install code is damaged. Copy it again from the console."
        LogInfo Session.Property("VINDEX_CODE_ERROR")
        If failInstall Then DecodeInstallCode = ERROR_INSTALL_FAILURE
        Exit Function
    End If
    On Error GoTo 0

    Set fields = CreateObject("Scripting.Dictionary")
    pairs = Split(payload, "&")
    For i = 0 To UBound(pairs)
        pair = pairs(i)
        kv = InStr(pair, "=")
        If kv > 1 Then
            key = Left(pair, kv - 1)
            On Error Resume Next
            val = PercentDecode(Mid(pair, kv + 1))
            If Err.Number <> 0 Then val = Chr(0)
            Err.Clear
            On Error GoTo 0
            If Not SafeValue(key, val) Then
                Session.Property("VINDEX_CODE_ERROR") = "The install code contains an invalid value. Create a new code."
                LogInfo Session.Property("VINDEX_CODE_ERROR")
        If failInstall Then DecodeInstallCode = ERROR_INSTALL_FAILURE
                Exit Function
            End If
            fields(key) = val
        End If
    Next

    If Not fields.Exists("m") Or Not fields.Exists("g") Then
        Session.Property("VINDEX_CODE_ERROR") = "The install code is incomplete. Create a new code."
        LogInfo Session.Property("VINDEX_CODE_ERROR")
        If failInstall Then DecodeInstallCode = ERROR_INSTALL_FAILURE
        Exit Function
    End If
    If fields.Exists("x") Then
        Dim nowUtc
        nowUtc = UnixNowUtc()
        If nowUtc < 0 Then
            Session.Property("VINDEX_CODE_ERROR") = "The device clock could not be read to check the install code."
            LogInfo Session.Property("VINDEX_CODE_ERROR")
            If failInstall Then DecodeInstallCode = ERROR_INSTALL_FAILURE
            Exit Function
        End If
        If CDbl(fields("x")) < CDbl(nowUtc) Then
            Session.Property("VINDEX_CODE_ERROR") = "This install code has expired. Create a new one in the console."
            LogInfo Session.Property("VINDEX_CODE_ERROR")
        If failInstall Then DecodeInstallCode = ERROR_INSTALL_FAILURE
            Exit Function
        End If
    End If

    SetIfEmpty "VINDEX_MANAGER", fields("m")
    SetIfEmpty "VINDEX_AGENT_GROUP", fields("g")
    ' Without r, enrolment goes to the first manager (manager_address takes one host, not a list).
    If fields.Exists("r") Then
        SetIfEmpty "VINDEX_REGISTRATION_SERVER", fields("r")
    Else
        firstManager = Split(fields("m"), ",")
        SetIfEmpty "VINDEX_REGISTRATION_SERVER", firstManager(0)
    End If
    ' A code without p/rp means the default ports (the console leaves them out when they are 1514
    ' and 1515). On a fresh install the empty property already gives the default; on a
    ' VINDEX_RECONFIGURE move an empty port would keep the current one, so the default is written.
    If fields.Exists("p") Then
        SetIfEmpty "VINDEX_MANAGER_PORT", fields("p")
    ElseIf Session.Property("VINDEX_RECONFIGURE") = "1" Then
        SetIfEmpty "VINDEX_MANAGER_PORT", "1514"
    End If
    If fields.Exists("rp") Then
        SetIfEmpty "VINDEX_REGISTRATION_PORT", fields("rp")
    ElseIf Session.Property("VINDEX_RECONFIGURE") = "1" Then
        SetIfEmpty "VINDEX_REGISTRATION_PORT", "1515"
    End If
    If fields.Exists("k") Then SetIfEmpty "VINDEX_REGISTRATION_PASSWORD", fields("k")
    Session.Property("VINDEX_CODE_VALID") = "1"
    Session.Property("VINDEX_CODE_ERROR") = ""
End Function

' ---------------------------------------------------------------------------------------------
' VINDEX_RECONFIGURE=1: move an installed agent to another manager address or port.
'
' An upgrade never rewrites ossec.conf (the upstream config action runs on a fresh install only,
' and ossec.conf is NeverOverwrite/Permanent). With VINDEX_RECONFIGURE=1 on an upgrade or on a
' re-run of the installed version, these actions rewrite only <client><server> address, port and
' protocol and <client><enrollment> manager_address and port, from VINDEX_MANAGER,
' VINDEX_MANAGER_PORT, VINDEX_PROTOCOL, VINDEX_REGISTRATION_SERVER, VINDEX_REGISTRATION_PORT or
' the INSTALL_CODE fields m, p, r, rp. client.keys and every other line of ossec.conf are kept.
' With properties only, a port that is not given keeps its current value. With an INSTALL_CODE, a
' code without p or rp means 1514 or 1515 (DecodeInstallCode), unless the property is given.
' VINDEX_RECONFIGURE accepts "1" (move) or "0" (off); any other value fails the install.
' ---------------------------------------------------------------------------------------------

Private Function CleanProp(ByVal name)
    CleanProp = Trim(Replace(Session.Property(name), Chr(34), ""))
End Function

Private Function ValidPort(ByVal v)
    ValidPort = False
    If SafeValue("p", v) Then ValidPort = (CDbl(v) >= 1 And CDbl(v) <= 65535)
End Function

Private Function ValidProtocol(ByVal v)
    Dim re
    Set re = New RegExp
    re.IgnoreCase = True
    re.Pattern = "^(tcp|udp)(,(tcp|udp))*$"
    ValidProtocol = re.Test(v)
End Function

' Name of the first invalid target property, or "" when all given values are valid.
Private Function BadTarget(ByVal m, ByVal p, ByVal proto, ByVal r, ByVal rp)
    BadTarget = ""
    If m <> "" And Not SafeValue("m", m) Then BadTarget = "VINDEX_MANAGER"
    If p <> "" And Not ValidPort(p) Then BadTarget = "VINDEX_MANAGER_PORT"
    If proto <> "" And Not ValidProtocol(proto) Then BadTarget = "VINDEX_PROTOCOL"
    If r <> "" And Not SafeValue("r", r) Then BadTarget = "VINDEX_REGISTRATION_SERVER"
    If rp <> "" And Not ValidPort(rp) Then BadTarget = "VINDEX_REGISTRATION_PORT"
End Function

' Immediate, fresh install only, before InstallInitialize: the same checks on the final
' properties (explicit VINDEX_*, legacy ADDRESS/AUTHD_SERVER/..., or the install code) before the
' upstream config action writes them into ossec.conf.
Function ValidateInstallTargets()
    Dim bad
    ValidateInstallTargets = ERROR_SUCCESS
    bad = BadTarget(CleanProp("VINDEX_MANAGER"), CleanProp("VINDEX_MANAGER_PORT"), CleanProp("VINDEX_PROTOCOL"), _
        CleanProp("VINDEX_REGISTRATION_SERVER"), CleanProp("VINDEX_REGISTRATION_PORT"))
    If bad <> "" Then
        LogInfo bad & " is not a valid host name, address list, port or protocol. Nothing was installed."
        ValidateInstallTargets = ERROR_INSTALL_FAILURE
    End If
End Function

' Immediate, before InstallInitialize (so before RemoveExistingProducts removes the installed
' version): validate the target values, then hand them to the deferred and rollback actions.
' Fails the install (nothing changed yet) on any invalid value.
Function PrepareReconfigure()
    Dim m, p, proto, r, rp, home, stamp, bad, flag
    PrepareReconfigure = ERROR_SUCCESS
    flag = Session.Property("VINDEX_RECONFIGURE")
    If flag = "0" Then
        LogInfo "VINDEX_RECONFIGURE=0: ossec.conf is left unchanged."
        Exit Function
    End If
    If flag <> "1" Then
        LogInfo "VINDEX_RECONFIGURE must be 1 (move this agent) or 0; got '" & flag & "'. Nothing was changed."
        PrepareReconfigure = ERROR_INSTALL_FAILURE
        Exit Function
    End If
    m = CleanProp("VINDEX_MANAGER")
    p = CleanProp("VINDEX_MANAGER_PORT")
    proto = CleanProp("VINDEX_PROTOCOL")
    r = CleanProp("VINDEX_REGISTRATION_SERVER")
    rp = CleanProp("VINDEX_REGISTRATION_PORT")
    bad = BadTarget(m, p, proto, r, rp)
    If bad <> "" Then
        LogInfo "VINDEX_RECONFIGURE: " & bad & " is not a valid host name, address list, port or protocol."
        PrepareReconfigure = ERROR_INSTALL_FAILURE
        Exit Function
    End If
    If m = "" And p = "" And proto = "" And r = "" And rp = "" Then
        LogInfo "VINDEX_RECONFIGURE=1 needs VINDEX_MANAGER, VINDEX_MANAGER_PORT, VINDEX_REGISTRATION_SERVER, VINDEX_REGISTRATION_PORT or an INSTALL_CODE."
        PrepareReconfigure = ERROR_INSTALL_FAILURE
        Exit Function
    End If
    home = Session.Property("APPLICATIONFOLDER")
    If Right(home, 1) <> "\" Then home = home & "\"
    ' The backup name ends in ossec.conf so SetWazuhPermissions keeps Authenticated Users off it.
    stamp = Year(Now) & Right("0" & Month(Now), 2) & Right("0" & Day(Now), 2) & "T" & _
        Right("0" & Hour(Now), 2) & Right("0" & Minute(Now), 2) & Right("0" & Second(Now), 2)
    Session.Property("VindexReconfigure") = home & "/+/" & m & "/+/" & p & "/+/" & proto & "/+/" & r & "/+/" & rp & _
        "/+/vindex-reconfigure-" & stamp & "-ossec.conf"
    Session.Property("VindexReconfigureRollback") = home & "/+/vindex-reconfigure-" & stamp & "-ossec.conf"
    LogInfo "VINDEX_RECONFIGURE: manager=" & m & " port=" & p & " protocol=" & proto & _
        " enrolment=" & r & " enrolment port=" & rp
End Function

' Value of the first <tag> in body, or "".
Private Function GetElement(ByVal body, ByVal tag)
    Dim re, ms
    Set re = New RegExp
    re.Pattern = "<" & tag & ">\s*([^<]*?)\s*</" & tag & ">"
    Set ms = re.Execute(body)
    GetElement = ""
    If ms.Count > 0 Then GetElement = ms(0).SubMatches(0)
End Function

' Sets <tag>value</tag> in a block body: replaces the first one, or appends one with indent.
Private Function SetElement(ByVal body, ByVal tag, ByVal value, ByVal indent)
    Dim re
    Set re = New RegExp
    re.Pattern = "<" & tag & ">[^<]*</" & tag & ">"
    If re.Test(body) Then
        SetElement = re.Replace(body, "<" & tag & ">" & value & "</" & tag & ">")
    Else
        re.Pattern = "(\s*)$"
        SetElement = re.Replace(body, vbCrLf & indent & "<" & tag & ">" & value & "</" & tag & ">$1")
    End If
End Function

' Leading spaces of the first element in a block body (the indent for new child elements).
Private Function ChildIndent(ByVal body, ByVal fallback)
    Dim re, ms
    Set re = New RegExp
    re.Pattern = "\n([ \t]*)<"
    Set ms = re.Execute(body)
    ChildIndent = fallback
    If ms.Count > 0 Then ChildIndent = ms(0).SubMatches(0)
End Function

' One-line description of the client section's servers and enrolment, for the log.
Private Function DescribeClient(ByVal client)
    Dim re, ms, i, out, body
    Set re = New RegExp
    re.Global = True
    re.Pattern = "<server>([\s\S]*?)</server>"
    Set ms = re.Execute(client)
    out = "servers"
    For i = 0 To ms.Count - 1
        body = ms(i).SubMatches(0)
        out = out & " " & GetElement(body, "address") & ":" & GetElement(body, "port") & "/" & GetElement(body, "protocol")
    Next
    re.Global = False
    re.Pattern = "<enrollment>([\s\S]*?)</enrollment>"
    Set ms = re.Execute(client)
    If ms.Count > 0 Then
        body = ms(0).SubMatches(0)
        out = out & "; enrolment " & GetElement(body, "manager_address") & ":" & GetElement(body, "port")
    Else
        out = out & "; no enrolment block"
    End If
    DescribeClient = out
End Function

' Pure text rewrite (no Session, no files) so it can be tested outside an MSI. Values must already
' be validated. Returns the new ossec.conf text; summary receives "old -> new".
Function RewriteClientSection(ByVal conf, ByVal m, ByVal p, ByVal proto, ByVal r, ByVal rp, ByRef summary)
    Dim re, ms, client, cStart, servers, template, indent, srvIndent, addrs, protos, i, body
    Dim blocks, enrol, ebody, regServer, newClient, k, before
    Set re = New RegExp
    re.Global = True
    re.Pattern = "<client>[\s\S]*?</client>"
    Set ms = re.Execute(conf)
    ' The first <client> section that is not inside an XML comment.
    cStart = -1
    For k = 0 To ms.Count - 1
        before = Left(conf, ms(k).FirstIndex)
        If InStrRev(before, "<!--") <= InStrRev(before, "-->") Then
            client = ms(k).Value
            cStart = ms(k).FirstIndex
            Exit For
        End If
    Next
    re.Global = False
    If cStart < 0 Then Err.Raise vbObjectError + 20, "Vindex", "ossec.conf has no <client> section"
    ' A comment inside <client> could hold a <server> block that the rewrite below would treat as
    ' live. Refuse rather than guess; the admin removes the comment and runs the move again.
    If InStr(client, "<!--") > 0 Then Err.Raise vbObjectError + 22, "Vindex", _
        "ossec.conf <client> section contains an XML comment; remove it and run VINDEX_RECONFIGURE again"
    newClient = client

    re.Global = True
    re.Pattern = "<server>([\s\S]*?)</server>"
    Set servers = re.Execute(client)
    If servers.Count = 0 Then Err.Raise vbObjectError + 21, "Vindex", "ossec.conf <client> has no <server> block"
    template = servers(0).SubMatches(0)
    indent = ChildIndent(template, "      ")
    re.Global = False
    re.Pattern = "([ \t]*)$"
    srvIndent = re.Execute(Left(client, servers(0).FirstIndex))(0).SubMatches(0)
    If proto <> "" Then protos = Split(LCase(proto), ",")

    If m <> "" Then
        ' New address list: one block per address, cloned from the first block (keeps any other
        ' child elements such as max_retries), replacing all existing <server> blocks.
        addrs = Split(m, ",")
        blocks = ""
        For i = 0 To UBound(addrs)
            body = SetElement(template, "address", Trim(addrs(i)), indent)
            If p <> "" Then body = SetElement(body, "port", p, indent)
            If proto <> "" Then
                If i <= UBound(protos) Then
                    body = SetElement(body, "protocol", protos(i), indent)
                Else
                    body = SetElement(body, "protocol", protos(UBound(protos)), indent)
                End If
            End If
            If i > 0 Then blocks = blocks & vbCrLf & srvIndent
            blocks = blocks & "<server>" & body & "</server>"
        Next
        newClient = Left(client, servers(0).FirstIndex) & Chr(1) & _
            Mid(client, servers(0).FirstIndex + servers(0).Length + 1)
        re.Global = True
        re.Pattern = "\s*<server>[\s\S]*?</server>"
        newClient = re.Replace(newClient, "")
        re.Global = False
        newClient = Replace(newClient, Chr(1), blocks)
    Else
        ' Same addresses: set port/protocol in every block, last match first so offsets hold.
        For k = servers.Count - 1 To 0 Step -1
            body = servers(k).SubMatches(0)
            If p <> "" Then body = SetElement(body, "port", p, indent)
            If proto <> "" Then
                If k <= UBound(protos) Then
                    body = SetElement(body, "protocol", protos(k), indent)
                Else
                    body = SetElement(body, "protocol", protos(UBound(protos)), indent)
                End If
            End If
            newClient = Left(newClient, servers(k).FirstIndex) & "<server>" & body & "</server>" & _
                Mid(newClient, servers(k).FirstIndex + servers(k).Length + 1)
        Next
    End If

    ' Enrolment: an explicit server or port is always written; without an explicit server, an
    ' existing manager_address follows the first new manager address (else re-enrolment would go
    ' to the old manager). With no <enrollment> block the agent enrols against the server address.
    regServer = r
    re.Pattern = "<enrollment>([\s\S]*?)</enrollment>"
    Set enrol = re.Execute(newClient)
    If enrol.Count > 0 Then
        ebody = enrol(0).SubMatches(0)
        If regServer = "" And m <> "" And GetElement(ebody, "manager_address") <> "" Then
            addrs = Split(m, ",")
            regServer = Trim(addrs(0))
        End If
        If regServer <> "" Then ebody = SetElement(ebody, "manager_address", regServer, ChildIndent(ebody, indent))
        If rp <> "" Then ebody = SetElement(ebody, "port", rp, ChildIndent(ebody, indent))
        newClient = Left(newClient, enrol(0).FirstIndex) & "<enrollment>" & ebody & "</enrollment>" & _
            Mid(newClient, enrol(0).FirstIndex + enrol(0).Length + 1)
    ElseIf r <> "" Or rp <> "" Then
        ebody = vbCrLf & indent & "<enabled>yes</enabled>"
        If r <> "" Then ebody = ebody & vbCrLf & indent & "<manager_address>" & r & "</manager_address>"
        If rp <> "" Then ebody = ebody & vbCrLf & indent & "<port>" & rp & "</port>"
        ebody = srvIndent & "<enrollment>" & ebody & vbCrLf & srvIndent & "</enrollment>" & vbCrLf
        re.Pattern = "([ \t]*)</client>$"
        newClient = re.Replace(newClient, ebody & "$1</client>")
    End If

    summary = DescribeClient(client) & " -> " & DescribeClient(newClient)
    RewriteClientSection = Left(conf, cStart) & newClient & Mid(conf, cStart + Len(client) + 1)
End Function

' Appends one line to <install dir>\vindex\setup.log, the endpoint setup script's log.
Private Sub SetupLog(ByVal home, ByVal msg)
    Dim fso, f, t, stamp
    On Error Resume Next
    Set fso = CreateObject("Scripting.FileSystemObject")
    If Not fso.FolderExists(home & "vindex") Then fso.CreateFolder home & "vindex"
    t = UnixNowUtc()
    If t >= 0 Then
        t = DateAdd("s", t, DateSerial(1970, 1, 1))
        stamp = Year(t) & "-" & Right("0" & Month(t), 2) & "-" & Right("0" & Day(t), 2) & " " & _
            Right("0" & Hour(t), 2) & ":" & Right("0" & Minute(t), 2) & ":" & Right("0" & Second(t), 2) & "Z"
    Else
        stamp = CStr(Now)
    End If
    Set f = fso.OpenTextFile(home & "vindex\setup.log", 8, True)
    f.WriteLine stamp & " " & msg
    f.Close
    On Error GoTo 0
End Sub

' Deferred, as SYSTEM, after InstallFiles (the agent service is stopped during an upgrade).
Function ReconfigureOssecConf()
    Dim args, home, conf, backup, fso, f, text, newText, summary, errMsg
    ReconfigureOssecConf = ERROR_SUCCESS
    args = Split(Session.Property("CustomActionData"), "/+/")
    home = args(0)
    conf = home & "ossec.conf"
    backup = home & args(6)
    Set fso = CreateObject("Scripting.FileSystemObject")
    On Error Resume Next
    Set f = fso.OpenTextFile(conf, 1)
    text = f.ReadAll
    f.Close
    newText = RewriteClientSection(text, args(1), args(2), args(3), args(4), args(5), summary)
    If Err.Number <> 0 Then
        errMsg = Err.Description
        Err.Clear
        On Error GoTo 0
        SetupLog home, "VINDEX_RECONFIGURE failed, ossec.conf unchanged: " & errMsg
        LogInfo "VINDEX_RECONFIGURE failed, ossec.conf unchanged: " & errMsg
        ReconfigureOssecConf = ERROR_INSTALL_FAILURE
        Exit Function
    End If
    If newText = text Then
        On Error GoTo 0
        SetupLog home, "VINDEX_RECONFIGURE: ossec.conf already has these values; unchanged (" & summary & ")."
        Exit Function
    End If
    fso.CopyFile conf, backup, True
    If Err.Number = 0 Then
        Set f = fso.OpenTextFile(conf, 2)
        f.Write newText
        f.Close
    End If
    If Err.Number <> 0 Then
        errMsg = Err.Description
        Err.Clear
        On Error GoTo 0
        SetupLog home, "VINDEX_RECONFIGURE failed writing ossec.conf: " & errMsg
        LogInfo "VINDEX_RECONFIGURE failed writing ossec.conf: " & errMsg
        ReconfigureOssecConf = ERROR_INSTALL_FAILURE
        Exit Function
    End If
    SetupLog home, "VINDEX_RECONFIGURE: " & summary & "; client.keys kept; backup " & backup
    LogInfo "VINDEX_RECONFIGURE: " & summary
    Err.Clear
    On Error GoTo 0
End Function

' Rollback of ReconfigureOssecConf: put the backup back if one was made.
Function RollbackReconfigure()
    Dim args, home, fso
    RollbackReconfigure = ERROR_SUCCESS
    On Error Resume Next
    args = Split(Session.Property("CustomActionData"), "/+/")
    home = args(0)
    Set fso = CreateObject("Scripting.FileSystemObject")
    If fso.FileExists(home & args(1)) Then
        fso.CopyFile home & args(1), home & "ossec.conf", True
        SetupLog home, "VINDEX_RECONFIGURE rolled back: ossec.conf restored from " & args(1)
    End If
    On Error GoTo 0
End Function

' Commit, on a re-run of the installed version only: the running agent re-reads ossec.conf.
Function RestartAgent()
    Dim sh, ex, attempt, out
    RestartAgent = ERROR_SUCCESS
    On Error Resume Next
    Set sh = CreateObject("WScript.Shell")
    sh.Run "NET STOP VindexSvc", 0, True
    For attempt = 1 To 12
        sh.Run "NET START VindexSvc", 0, True
        Set ex = sh.Exec(sh.ExpandEnvironmentStrings("%SystemRoot%") & "\System32\sc.exe query VindexSvc")
        out = ex.StdOut.ReadAll()
        If InStr(out, ": 4 ") > 0 Then Exit For
        sh.Run "cmd /c ping -n 6 127.0.0.1 >nul", 0, True
    Next
    LogInfo "VINDEX_RECONFIGURE: VindexSvc restarted."
    On Error GoTo 0
End Function
