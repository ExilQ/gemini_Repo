using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace ZeroDelaySandbox;

public enum IsolationMode
{
    AppContainer,
    LowIntegrity
}

public class LaunchOptions
{
    public IsolationMode Mode { get; set; } = IsolationMode.AppContainer;
    public bool AllowInternet { get; set; } = true;
    public bool BlockClipboard { get; set; } = true;
    public bool AutoCleanupOnExit { get; set; } = true;
}

public class SandboxSession
{
    public string Id { get; init; } = "";
    public string AppName { get; init; } = "";
    public string OriginalPath { get; init; } = "";
    public string BoxDir { get; init; } = "";
    public string? AppContainerName { get; init; }
    public IsolationMode Mode { get; init; }
    public bool AutoCleanupOnExit { get; init; }
    public int ProcessId { get; init; }
    public IntPtr ProcessHandle { get; set; }
    public IntPtr JobHandle { get; set; }
    public bool IsExited { get; set; }
    public bool IsCleaned { get; set; }
    public string StatusText { get; set; } = "실행 중";
}

public static class SandboxEngine
{
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint CREATE_SUSPENDED = 0x00000004;
    private const uint CREATE_NEW_CONSOLE = 0x00000010;
    private const uint SE_GROUP_ENABLED = 0x00000004;
    private const uint SE_GROUP_INTEGRITY = 0x00000020;

    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    private const uint JOB_OBJECT_UILIMIT_HANDLES = 0x00000001;
    private const uint JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002;
    private const uint JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004;
    private const uint JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008;
    private const uint JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010;
    private const uint JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020;
    private const uint JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040;
    private const uint JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080;

    private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_ADJUST_DEFAULT = 0x0080;
    private const uint DISABLE_MAX_PRIVILEGE = 0x0001;
    private const int TokenIntegrityLevel = 25;

    private const uint SDDL_REVISION_1 = 1;
    private const int SE_FILE_OBJECT = 1;
    private const uint LABEL_SECURITY_INFORMATION = 0x00000010;
    private const uint STILL_ACTIVE = 259;

    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = new(0x00020009);
    private const long MaxCopyFolderBytes = 300L * 1024L * 1024L;

    public static string BoxesRoot =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ZeroDelaySandbox", "Boxes");

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_CAPABILITIES
    {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_MANDATORY_LABEL
    {
        public SID_AND_ATTRIBUTES Label;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public IntPtr lpReserved;
        public IntPtr lpDesktop;
        public IntPtr lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOEX
    {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_UI_RESTRICTIONS
    {
        public uint UIRestrictionsClass;
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int CreateAppContainerProfile(
        string pszAppContainerName,
        string pszDisplayName,
        string pszDescription,
        IntPtr pCapabilities,
        uint dwCapabilityCount,
        out IntPtr ppSidAppContainerSid);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(
        string pszAppContainerName,
        out IntPtr ppsidAppContainerSid);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeleteAppContainerProfile(string pszAppContainerName);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern IntPtr FreeSid(IntPtr pSid);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSidToSidW(string StringSid, out IntPtr Sid);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string StringSecurityDescriptor,
        uint StringSDRevision,
        out IntPtr SecurityDescriptor,
        out uint SecurityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorSacl(
        IntPtr pSecurityDescriptor,
        out bool lpbSaclPresent,
        out IntPtr pSacl,
        out bool lpbSaclDefaulted);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint SetNamedSecurityInfoW(
        string pObjectName,
        int ObjectType,
        uint SecurityInfo,
        IntPtr psidOwner,
        IntPtr psidGroup,
        IntPtr pDacl,
        IntPtr pSacl);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateRestrictedToken(
        IntPtr ExistingTokenHandle,
        uint Flags,
        uint DisableSidCount,
        IntPtr SidsToDisable,
        uint DeletePrivilegeCount,
        IntPtr PrivilegesToDelete,
        uint RestrictedSidCount,
        IntPtr SidsToRestrict,
        out IntPtr NewTokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(
        IntPtr TokenHandle,
        int TokenInformationClass,
        IntPtr TokenInformation,
        int TokenInformationLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetLengthSid(IntPtr pSid);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUserW(
        IntPtr hToken,
        string? lpApplicationName,
        StringBuilder? lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(
        string? lpApplicationName,
        StringBuilder? lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOEX lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(
        IntPtr lpAttributeList,
        int dwAttributeCount,
        int dwFlags,
        ref IntPtr lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(
        IntPtr lpAttributeList,
        uint dwFlags,
        IntPtr Attribute,
        IntPtr lpValue,
        IntPtr cbSize,
        IntPtr lpPreviousValue,
        IntPtr lpReturnSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int JobObjectInfoClass,
        IntPtr lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr hThread);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    public static SandboxSession LaunchIsolated(string exePath, LaunchOptions options)
    {
        if (!File.Exists(exePath))
            throw new FileNotFoundException("실행 파일을 찾을 수 없습니다.", exePath);

        string id = Guid.NewGuid().ToString("N")[..10];
        string appName = Path.GetFileName(exePath);
        string boxDir = Path.Combine(BoxesRoot, $"{Path.GetFileNameWithoutExtension(exePath)}_{id}");
        string appDir = Path.Combine(boxDir, "app");
        string profileDir = Path.Combine(boxDir, "profile");
        string roamingDir = Path.Combine(profileDir, "AppData", "Roaming");
        string localDir = Path.Combine(profileDir, "AppData", "Local");
        string tempDir = Path.Combine(boxDir, "temp");

        Directory.CreateDirectory(appDir);
        Directory.CreateDirectory(roamingDir);
        Directory.CreateDirectory(localDir);
        Directory.CreateDirectory(tempDir);

        // 실행 파일 스테이징: 원본 보호를 위해 격리 공간에 복사 (대용량 폴더 앱은 읽기 전용 참조)
        (string runExePath, string? readOnlySourceDir) = StageTargetExecutable(exePath, appDir);

        IntPtr jobHandle = CreateRestrictedJob(options.BlockClipboard);
        IntPtr envPtr = BuildIsolatedEnvironmentBlock(profileDir, roamingDir, localDir, tempDir);

        try
        {
            if (options.Mode == IsolationMode.AppContainer)
            {
                string profileName = $"ZeroDelay.Box.{id}";
                PROCESS_INFORMATION pi = LaunchInAppContainer(
                    runExePath, boxDir, readOnlySourceDir, profileName, options.AllowInternet, envPtr);

                AttachAndResume(jobHandle, pi);
                return new SandboxSession
                {
                    Id = id,
                    AppName = appName,
                    OriginalPath = exePath,
                    BoxDir = boxDir,
                    AppContainerName = profileName,
                    Mode = IsolationMode.AppContainer,
                    AutoCleanupOnExit = options.AutoCleanupOnExit,
                    ProcessId = pi.dwProcessId,
                    ProcessHandle = pi.hProcess,
                    JobHandle = jobHandle
                };
            }
            else
            {
                SetLowIntegrityLabel(boxDir);
                PROCESS_INFORMATION pi = LaunchInLowIntegrity(runExePath, envPtr);

                AttachAndResume(jobHandle, pi);
                return new SandboxSession
                {
                    Id = id,
                    AppName = appName,
                    OriginalPath = exePath,
                    BoxDir = boxDir,
                    Mode = IsolationMode.LowIntegrity,
                    AutoCleanupOnExit = options.AutoCleanupOnExit,
                    ProcessId = pi.dwProcessId,
                    ProcessHandle = pi.hProcess,
                    JobHandle = jobHandle
                };
            }
        }
        catch
        {
            if (jobHandle != IntPtr.Zero) CloseHandle(jobHandle);
            TryDeleteDirectory(boxDir);
            throw;
        }
        finally
        {
            if (envPtr != IntPtr.Zero) Marshal.FreeHGlobal(envPtr);
        }
    }

    private static (string runExePath, string? readOnlySourceDir) StageTargetExecutable(string exePath, string appDir)
    {
        string sourceDir = Path.GetDirectoryName(exePath)!;
        string exeName = Path.GetFileName(exePath);

        bool isSensitiveSharedDir = IsSensitiveSharedFolder(sourceDir);
        bool hasSiblingDlls = false;
        if (!isSensitiveSharedDir)
        {
            try
            {
                hasSiblingDlls = Directory.EnumerateFiles(sourceDir, "*.dll", SearchOption.TopDirectoryOnly).Any();
            }
            catch { }
        }

        if (!hasSiblingDlls || isSensitiveSharedDir)
        {
            // 단일 EXE이거나 Desktop/Downloads 등 공용 폴더에 있는 경우: 해당 EXE만 격리 폴더로 복사
            string destExe = Path.Combine(appDir, exeName);
            File.Copy(exePath, destExe, true);
            return (destExe, null);
        }

        // 전용 앱 폴더(DLL 포함): 300MB 이하이면 폴더째 격리 공간으로 복사, 초과 시 읽기 전용 참조
        long totalBytes = MeasureDirectorySize(sourceDir, MaxCopyFolderBytes + 1);
        if (totalBytes <= MaxCopyFolderBytes)
        {
            CopyDirectoryRecursive(sourceDir, appDir);
            return (Path.Combine(appDir, exeName), null);
        }

        return (exePath, sourceDir);
    }

    private static bool IsSensitiveSharedFolder(string dir)
    {
        string norm = Path.GetFullPath(dir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.Equals(norm, Path.GetPathRoot(norm)?.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
            return true;

        var specials = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
            Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
            Environment.GetFolderPath(Environment.SpecialFolder.MyMusic),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
            Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar)
        };

        return specials.Any(s => !string.IsNullOrEmpty(s) &&
            string.Equals(norm, Path.GetFullPath(s).TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase));
    }

    private static long MeasureDirectorySize(string dir, long stopAfter)
    {
        long sum = 0;
        try
        {
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                sum += new FileInfo(f).Length;
                if (sum >= stopAfter) return sum;
            }
        }
        catch { return stopAfter; }
        return sum;
    }

    private static void CopyDirectoryRecursive(string src, string dst)
    {
        Directory.CreateDirectory(dst);
        foreach (var file in Directory.GetFiles(src))
        {
            File.Copy(file, Path.Combine(dst, Path.GetFileName(file)), true);
        }
        foreach (var sub in Directory.GetDirectories(src))
        {
            CopyDirectoryRecursive(sub, Path.Combine(dst, Path.GetFileName(sub)));
        }
    }

    private static PROCESS_INFORMATION LaunchInAppContainer(
        string exePath,
        string boxDir,
        string? readOnlySourceDir,
        string profileName,
        bool allowInternet,
        IntPtr envPtr)
    {
        IntPtr appContainerSid = IntPtr.Zero;
        IntPtr attrList = IntPtr.Zero;
        IntPtr capArrayPtr = IntPtr.Zero;
        var capSids = new List<IntPtr>();

        try
        {
            int hr = CreateAppContainerProfile(
                profileName,
                "ZeroDelay Isolated App",
                "ZeroDelay Sandbox Isolation Profile",
                IntPtr.Zero,
                0,
                out appContainerSid);

            if (hr == unchecked((int)0x800700B7)) // ERROR_ALREADY_EXISTS
            {
                hr = DeriveAppContainerSidFromAppContainerName(profileName, out appContainerSid);
            }
            if (hr != 0 || appContainerSid == IntPtr.Zero)
                throw new Win32Exception(hr, $"AppContainer 프로필 생성 실패 (0x{hr:X8})");

            // 격리 폴더에만 AppContainer SID 전체 권한 부여 (외부 호스트 파일은 커널이 원천 차단)
            var sidObj = new SecurityIdentifier(appContainerSid);
            GrantDirectoryAccess(boxDir, sidObj, FileSystemRights.FullControl);
            if (!string.IsNullOrEmpty(readOnlySourceDir))
            {
                GrantDirectoryAccess(readOnlySourceDir, sidObj, FileSystemRights.ReadAndExecute);
            }

            if (allowInternet)
            {
                // InternetClient + PrivateNetworkClientServer
                foreach (var sidStr in new[] { "S-1-15-3-1", "S-1-15-3-3" })
                {
                    if (ConvertStringSidToSidW(sidStr, out IntPtr capSid))
                        capSids.Add(capSid);
                }
            }

            if (capSids.Count > 0)
            {
                int itemSize = Marshal.SizeOf<SID_AND_ATTRIBUTES>();
                capArrayPtr = Marshal.AllocHGlobal(itemSize * capSids.Count);
                for (int i = 0; i < capSids.Count; i++)
                {
                    var entry = new SID_AND_ATTRIBUTES { Sid = capSids[i], Attributes = SE_GROUP_ENABLED };
                    Marshal.StructureToPtr(entry, IntPtr.Add(capArrayPtr, i * itemSize), false);
                }
            }

            var secCaps = new SECURITY_CAPABILITIES
            {
                AppContainerSid = appContainerSid,
                Capabilities = capArrayPtr,
                CapabilityCount = (uint)capSids.Count,
                Reserved = 0
            };

            IntPtr listSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize);
            attrList = Marshal.AllocHGlobal(listSize);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref listSize))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ProcThreadAttributeList 초기화 실패");

            IntPtr secCapsPtr = Marshal.AllocHGlobal(Marshal.SizeOf<SECURITY_CAPABILITIES>());
            try
            {
                Marshal.StructureToPtr(secCaps, secCapsPtr, false);
                if (!UpdateProcThreadAttribute(
                    attrList,
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    secCapsPtr,
                    (IntPtr)Marshal.SizeOf<SECURITY_CAPABILITIES>(),
                    IntPtr.Zero,
                    IntPtr.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "AppContainer 보안 속성 설정 실패");
                }

                var siEx = new STARTUPINFOEX
                {
                    StartupInfo = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFOEX>() },
                    lpAttributeList = attrList
                };

                var cmdLine = new StringBuilder($"\"{exePath}\"");
                uint flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | CREATE_NEW_CONSOLE;

                if (!CreateProcessW(
                    exePath,
                    cmdLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    flags,
                    envPtr,
                    Path.GetDirectoryName(exePath),
                    ref siEx,
                    out PROCESS_INFORMATION pi))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new Win32Exception(err, $"AppContainer 실행 실패 (오류 코드 {err}). 호환 격리(Low Integrity) 모드로 다시 시도해 보세요.");
                }

                return pi;
            }
            finally
            {
                Marshal.FreeHGlobal(secCapsPtr);
            }
        }
        finally
        {
            if (attrList != IntPtr.Zero)
            {
                DeleteProcThreadAttributeList(attrList);
                Marshal.FreeHGlobal(attrList);
            }
            if (capArrayPtr != IntPtr.Zero) Marshal.FreeHGlobal(capArrayPtr);
            foreach (var s in capSids) LocalFree(s);
            if (appContainerSid != IntPtr.Zero) FreeSid(appContainerSid);
        }
    }

    private static PROCESS_INFORMATION LaunchInLowIntegrity(string exePath, IntPtr envPtr)
    {
        IntPtr hToken = IntPtr.Zero;
        IntPtr hRestricted = IntPtr.Zero;
        IntPtr lowSid = IntPtr.Zero;
        IntPtr tmlBuf = IntPtr.Zero;

        try
        {
            uint access = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
            if (!OpenProcessToken(GetCurrentProcess(), access, out hToken))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "프로세스 토큰 열기 실패");

            if (!CreateRestrictedToken(hToken, DISABLE_MAX_PRIVILEGE, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out hRestricted))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "제한 토큰 생성 실패");

            if (!ConvertStringSidToSidW("S-1-16-4096", out lowSid))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Low Integrity SID 생성 실패");

            int tmlSize = Marshal.SizeOf<TOKEN_MANDATORY_LABEL>();
            int sidLen = (int)GetLengthSid(lowSid);
            tmlBuf = Marshal.AllocHGlobal(tmlSize + sidLen);

            IntPtr sidDest = IntPtr.Add(tmlBuf, tmlSize);
            byte[] sidBytes = new byte[sidLen];
            Marshal.Copy(lowSid, sidBytes, 0, sidLen);
            Marshal.Copy(sidBytes, 0, sidDest, sidLen);

            var tml = new TOKEN_MANDATORY_LABEL
            {
                Label = new SID_AND_ATTRIBUTES { Sid = sidDest, Attributes = SE_GROUP_INTEGRITY }
            };
            Marshal.StructureToPtr(tml, tmlBuf, false);

            if (!SetTokenInformation(hRestricted, TokenIntegrityLevel, tmlBuf, tmlSize + sidLen))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Low Integrity 토큰 설정 실패");

            var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
            var cmdLine = new StringBuilder($"\"{exePath}\"");
            uint flags = CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | CREATE_NEW_CONSOLE;

            if (!CreateProcessAsUserW(
                hRestricted,
                exePath,
                cmdLine,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                flags,
                envPtr,
                Path.GetDirectoryName(exePath),
                ref si,
                out PROCESS_INFORMATION pi))
            {
                int err = Marshal.GetLastWin32Error();
                throw new Win32Exception(err, $"호환 격리 실행 실패 (오류 코드 {err})");
            }

            return pi;
        }
        finally
        {
            if (tmlBuf != IntPtr.Zero) Marshal.FreeHGlobal(tmlBuf);
            if (lowSid != IntPtr.Zero) LocalFree(lowSid);
            if (hRestricted != IntPtr.Zero) CloseHandle(hRestricted);
            if (hToken != IntPtr.Zero) CloseHandle(hToken);
        }
    }

    private static void GrantDirectoryAccess(string dirPath, SecurityIdentifier sid, FileSystemRights rights)
    {
        var dirInfo = new DirectoryInfo(dirPath);
        DirectorySecurity sec = dirInfo.GetAccessControl();
        var rule = new FileSystemAccessRule(
            sid,
            rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow);
        sec.AddAccessRule(rule);
        dirInfo.SetAccessControl(sec);
    }

    private static void SetLowIntegrityLabel(string dirPath)
    {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "S:(ML;OICI;NW;;;LW)", SDDL_REVISION_1, out IntPtr sd, out _))
            return;

        try
        {
            if (GetSecurityDescriptorSacl(sd, out bool present, out IntPtr sacl, out _) && present)
            {
                SetNamedSecurityInfoW(
                    dirPath,
                    SE_FILE_OBJECT,
                    LABEL_SECURITY_INFORMATION,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    sacl);
            }
        }
        finally
        {
            LocalFree(sd);
        }
    }

    private static IntPtr CreateRestrictedJob(bool blockClipboard)
    {
        IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null);
        if (hJob == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Job Object 생성 실패");

        var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        int extSize = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr extPtr = Marshal.AllocHGlobal(extSize);
        try
        {
            Marshal.StructureToPtr(ext, extPtr, false);
            SetInformationJobObject(hJob, 9, extPtr, (uint)extSize);
        }
        finally
        {
            Marshal.FreeHGlobal(extPtr);
        }

        uint uiFlags = JOB_OBJECT_UILIMIT_HANDLES |
                       JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
                       JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                       JOB_OBJECT_UILIMIT_GLOBALATOMS |
                       JOB_OBJECT_UILIMIT_DESKTOP |
                       JOB_OBJECT_UILIMIT_EXITWINDOWS;
        if (blockClipboard)
        {
            uiFlags |= JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
        }

        var ui = new JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass = uiFlags };
        int uiSize = Marshal.SizeOf<JOBOBJECT_BASIC_UI_RESTRICTIONS>();
        IntPtr uiPtr = Marshal.AllocHGlobal(uiSize);
        try
        {
            Marshal.StructureToPtr(ui, uiPtr, false);
            SetInformationJobObject(hJob, 4, uiPtr, (uint)uiSize);
        }
        finally
        {
            Marshal.FreeHGlobal(uiPtr);
        }

        return hJob;
    }

    private static void AttachAndResume(IntPtr jobHandle, PROCESS_INFORMATION pi)
    {
        try
        {
            AssignProcessToJobObject(jobHandle, pi.hProcess);
            ResumeThread(pi.hThread);
        }
        finally
        {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
        }
    }

    private static IntPtr BuildIsolatedEnvironmentBlock(string profileDir, string roamingDir, string localDir, string tempDir)
    {
        var env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry de in Environment.GetEnvironmentVariables())
        {
            if (de.Key is string k && de.Value is string v)
                env[k] = v;
        }

        env["USERPROFILE"] = profileDir;
        env["HOMEPATH"] = profileDir;
        env["APPDATA"] = roamingDir;
        env["LOCALAPPDATA"] = localDir;
        env["TEMP"] = tempDir;
        env["TMP"] = tempDir;

        var sb = new StringBuilder();
        foreach (var kv in env)
        {
            sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        }
        sb.Append('\0');

        byte[] bytes = Encoding.Unicode.GetBytes(sb.ToString());
        IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return ptr;
    }

    public static bool IsProcessRunning(SandboxSession session)
    {
        if (session.IsExited || session.ProcessHandle == IntPtr.Zero)
            return false;

        if (GetExitCodeProcess(session.ProcessHandle, out uint code))
            return code == STILL_ACTIVE;

        return false;
    }

    public static void TerminateSession(SandboxSession session)
    {
        if (session.JobHandle != IntPtr.Zero)
        {
            TerminateJobObject(session.JobHandle, 1);
            CloseHandle(session.JobHandle);
            session.JobHandle = IntPtr.Zero;
        }
        if (session.ProcessHandle != IntPtr.Zero)
        {
            CloseHandle(session.ProcessHandle);
            session.ProcessHandle = IntPtr.Zero;
        }
        session.IsExited = true;
        session.StatusText = "종료됨";
    }

    public static void CleanupSession(SandboxSession session)
    {
        if (!session.IsExited)
            TerminateSession(session);

        if (!string.IsNullOrEmpty(session.AppContainerName))
        {
            try { DeleteAppContainerProfile(session.AppContainerName); } catch { }
        }

        if (TryDeleteDirectory(session.BoxDir))
        {
            session.IsCleaned = true;
            session.StatusText = "종료됨 (흔적 삭제 완료)";
        }
    }

    private static bool TryDeleteDirectory(string path)
    {
        if (!Directory.Exists(path)) return true;
        try
        {
            Directory.Delete(path, true);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
