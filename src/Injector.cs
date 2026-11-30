using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace UniInjector
{
    internal enum TargetArch
    {
        Unknown = 0,
        X86,
        X64,
        Arm64,
        Arm32
    }

    internal sealed class InjectResult
    {
        public readonly bool Ok;
        public readonly string Message;

        /// <summary>NTSTATUS from the loader, or 0 when the failure was local.</summary>
        public readonly int Status;

        private InjectResult(bool ok, string message, int status)
        {
            Ok = ok;
            Message = message;
            Status = status;
        }

        public static InjectResult Success(string message)
        {
            return new InjectResult(true, message, 0);
        }

        public static InjectResult Failure(string message)
        {
            return new InjectResult(false, message, 0);
        }

        public static InjectResult Failure(string message, int status)
        {
            return new InjectResult(false, message, status);
        }
    }

    /// <summary>
    /// DLL injection in the style of Process Hacker: a small stub is injected into the target
    /// which calls the native loader (ntdll!LdrLoadDll) with a UNICODE_STRING built in the
    /// target's address space, and the resulting NTSTATUS is read back.
    ///
    /// If the loader cannot find the DLL's dependencies the load is retried once with
    /// LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, so dependencies sitting next to the DLL resolve the way
    /// they would with LoadLibraryEx + LOAD_WITH_ALTERED_SEARCH_PATH.
    /// </summary>
    internal static class Injector
    {
        private const uint Access = Native.PROCESS_CREATE_THREAD
                                    | Native.PROCESS_VM_OPERATION
                                    | Native.PROCESS_VM_WRITE
                                    | Native.PROCESS_VM_READ
                                    | Native.PROCESS_QUERY_INFORMATION;

        private const int StatusDllNotFound = unchecked((int)0xC0000135);

        // Layout of the single page mapped into the target process.
        private const int PageSize = 0x1000;
        private const int PathOffset = 0x000;
        private const int PathCapacity = 0x3FE;
        private const int DirectoryOffset = 0x400;
        private const int DirectoryCapacity = 0x400;
        private const int UnicodeStringOffset = 0x800;
        private const int HandleOffset = 0x820;
        private const int StatusOffset = 0x828;
        private const int FlagsOffset = 0x830;
        private const int SearchPathSlotOffset = 0x840;
        private const int CodeOffset = 0x900;

        /// <summary>
        /// Architecture of this process. Queried rather than guessed from the OS, so an x64 build
        /// running under emulation on ARM64 still reports x64 instead of ARM64.
        /// </summary>
        public static TargetArch CurrentArch
        {
            get
            {
                try
                {
                    ushort processMachine;
                    ushort nativeMachine;
                    if (Native.IsWow64Process2(Native.GetCurrentProcess(), out processMachine, out nativeMachine))
                    {
                        if (processMachine == 0x014C) return TargetArch.X86;
                        if (processMachine == 0x8664) return TargetArch.X64;
                        if (processMachine == 0xAA64) return TargetArch.Arm64;
                        if (processMachine == 0x01C4) return TargetArch.Arm32;
                        if (processMachine == 0)
                        {
                            // Native process: it runs at the OS architecture.
                            if (nativeMachine == 0xAA64) return TargetArch.Arm64;
                            if (nativeMachine == 0x014C) return TargetArch.X86;
                            return TargetArch.X64;
                        }
                    }
                }
                catch (EntryPointNotFoundException)
                {
                }
                catch (DllNotFoundException)
                {
                }

                return Environment.Is64BitProcess ? TargetArch.X64 : TargetArch.X86;
            }
        }

        public static string ArchText(TargetArch arch)
        {
            switch (arch)
            {
                case TargetArch.X86: return "x86";
                case TargetArch.X64: return "x64";
                case TargetArch.Arm64: return "ARM64";
                case TargetArch.Arm32: return "ARM32";
                default: return "?";
            }
        }

        public static bool IsElevated
        {
            get
            {
                try
                {
                    using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                    {
                        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                    }
                }
                catch (Exception)
                {
                    return false;
                }
            }
        }

        /// <summary>Architecture of a running process, or Unknown when it cannot be queried.</summary>
        public static TargetArch GetArch(int pid)
        {
            IntPtr process = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (process == IntPtr.Zero)
            {
                process = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION, false, pid);
            }
            if (process == IntPtr.Zero)
            {
                return TargetArch.Unknown;
            }

            try
            {
                return GetArchFromHandle(process);
            }
            finally
            {
                Native.CloseHandle(process);
            }
        }

        /// <summary>Architecture of the process behind an already open handle.</summary>
        private static TargetArch GetArchFromHandle(IntPtr process)
        {
            ushort processMachine;
            ushort nativeMachine;
            try
            {
                if (Native.IsWow64Process2(process, out processMachine, out nativeMachine))
                {
                    if (processMachine == 0x014C) return TargetArch.X86;
                    if (processMachine == 0x8664) return TargetArch.X64;
                    if (processMachine == 0xAA64) return TargetArch.Arm64;
                    if (processMachine == 0x01C4) return TargetArch.Arm32;
                    if (processMachine == 0)
                    {
                        // Native process: it runs at the OS architecture.
                        if (nativeMachine == 0xAA64) return TargetArch.Arm64;
                        if (nativeMachine == 0x014C) return TargetArch.X86;
                        return TargetArch.X64;
                    }
                }
            }
            catch (EntryPointNotFoundException)
            {
                // Older Windows: fall back to IsWow64Process below.
            }
            catch (DllNotFoundException)
            {
            }

            bool wow64;
            if (Native.IsWow64Process(process, out wow64))
            {
                if (wow64) return TargetArch.X86;
                return Environment.Is64BitOperatingSystem ? TargetArch.X64 : TargetArch.X86;
            }

            return TargetArch.Unknown;
        }

        /// <summary>Grants SeDebugPrivilege when the process token allows it.</summary>
        public static bool EnableDebugPrivilege()
        {
            IntPtr token = IntPtr.Zero;
            try
            {
                if (!Native.OpenProcessToken(Native.GetCurrentProcess(), Native.TOKEN_ADJUST_PRIVILEGES | Native.TOKEN_QUERY, out token))
                {
                    return false;
                }

                Native.LUID luid;
                if (!Native.LookupPrivilegeValue(null, "SeDebugPrivilege", out luid))
                {
                    return false;
                }

                var privileges = new Native.TOKEN_PRIVILEGES();
                privileges.PrivilegeCount = 1;
                privileges.Privilege.Luid = luid;
                privileges.Privilege.Attributes = Native.SE_PRIVILEGE_ENABLED;

                if (!Native.AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero))
                {
                    return false;
                }

                // ERROR_NOT_ALL_ASSIGNED (1300) means the privilege was not granted.
                return Marshal.GetLastWin32Error() != 1300;
            }
            catch (Exception)
            {
                return false;
            }
            finally
            {
                if (token != IntPtr.Zero) Native.CloseHandle(token);
            }
        }

        /// <summary>Injects a DLL into the process with the given id.</summary>
        public static InjectResult Inject(int pid, string dllPath)
        {
            if (string.IsNullOrEmpty(dllPath))
            {
                return InjectResult.Failure("No DLL selected.");
            }

            dllPath = dllPath.Trim().Trim('"');
            try
            {
                dllPath = Path.GetFullPath(dllPath);
            }
            catch (Exception ex)
            {
                return InjectResult.Failure("Invalid DLL path: " + ex.Message);
            }

            if (!File.Exists(dllPath))
            {
                return InjectResult.Failure("DLL not found: " + dllPath);
            }

            TargetArch target = GetArch(pid);
            TargetArch self = CurrentArch;
            if (self != TargetArch.X64 && self != TargetArch.X86)
            {
                // The stubs exist only for these two instruction sets, so never fall back to one of
                // them for any other build.
                return InjectResult.Failure("This " + ArchText(self) + " build cannot inject; use an x86 or x64 build.");
            }
            if (target != TargetArch.Unknown && target != self)
            {
                return InjectResult.Failure("Architecture mismatch: the target is " + ArchText(target)
                                            + " and this injector build is " + ArchText(self) + ".");
            }

            // LdrLoadDll raises an exception (and takes the target down) for images it cannot parse,
            // so reject anything that is not a real DLL before touching the target.
            PeImage image = PeFile.Read(dllPath);
            if (!image.IsPe)
            {
                return InjectResult.Failure(Path.GetFileName(dllPath) + " is not a valid PE image.");
            }
            if (!image.IsDll)
            {
                return InjectResult.Failure(Path.GetFileName(dllPath) + " is an executable, not a DLL.");
            }
            if (image.Arch != TargetArch.Unknown && target != TargetArch.Unknown && image.Arch != target)
            {
                return InjectResult.Failure("The DLL is " + ArchText(image.Arch) + " but the target process is "
                                            + ArchText(target) + ". Use a " + ArchText(target) + " build of the DLL.");
            }

            if (dllPath.Length * 2 + 2 > PathCapacity)
            {
                return InjectResult.Failure("The DLL path is too long to inject.");
            }

            IntPtr ldrLoadDll = Native.GetProcAddress(Native.GetModuleHandle("ntdll.dll"), "LdrLoadDll");
            if (ldrLoadDll == IntPtr.Zero)
            {
                return InjectResult.Failure("Could not resolve ntdll!LdrLoadDll.");
            }

            EnableDebugPrivilege();

            IntPtr process = Native.OpenProcess(Access, false, pid);
            if (process == IntPtr.Zero)
            {
                if (Marshal.GetLastWin32Error() == 87)
                {
                    return InjectResult.Failure("There is no process with id " + pid + " (it may have exited).");
                }
                return InjectResult.Failure("OpenProcess failed for PID " + pid + ": " + LastErrorHint()
                                            + " Try running the injector as administrator.");
            }

            IntPtr remote = IntPtr.Zero;
            try
            {
                // The architecture may have been unreadable before the process was opened. Ask again
                // through this handle so a stub of the wrong bitness is never started in the target.
                if (target == TargetArch.Unknown)
                {
                    target = GetArchFromHandle(process);
                    if (target != TargetArch.Unknown && target != self)
                    {
                        return InjectResult.Failure("Architecture mismatch: the target is " + ArchText(target)
                                                    + " and this injector build is " + ArchText(self) + ".");
                    }
                }

                remote = Native.VirtualAllocEx(process, IntPtr.Zero, (UIntPtr)PageSize,
                                               Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
                if (remote == IntPtr.Zero)
                {
                    return InjectResult.Failure("VirtualAllocEx failed: " + LastErrorHint());
                }

                ulong remoteBase = (ulong)remote.ToInt64();
                byte[] page = BuildPage(self, remoteBase, dllPath, ldrLoadDll);

                UIntPtr written;
                if (!Native.WriteProcessMemory(process, remote, page, (UIntPtr)page.Length, out written))
                {
                    return InjectResult.Failure("WriteProcessMemory failed: " + LastErrorHint());
                }

                InjectResult result = RunRemoteLoad(process, remoteBase, self, 0, pid, dllPath, target);

                // Dependencies sitting next to the DLL are not on the target's default search path.
                // Retry with the DLL's own folder as the search path, which is what
                // LoadLibraryEx + LOAD_WITH_ALTERED_SEARCH_PATH does.
                if (!result.Ok && result.Status == StatusDllNotFound)
                {
                    InjectResult retry = RunRemoteLoad(process, remoteBase, self,
                                                       remoteBase + (ulong)DirectoryOffset, pid, dllPath, target);
                    if (retry.Ok)
                    {
                        return InjectResult.Success(retry.Message
                                                    + " Its dependencies were found in the DLL's folder.");
                    }

                    return retry;
                }

                return result;
            }
            finally
            {
                if (remote != IntPtr.Zero) Native.VirtualFreeEx(process, remote, UIntPtr.Zero, Native.MEM_RELEASE);
                Native.CloseHandle(process);
            }
        }

        /// <summary>Runs one LdrLoadDll attempt and reads the module handle and status back.</summary>
        private static InjectResult RunRemoteLoad(IntPtr process, ulong remoteBase, TargetArch arch,
                                                  ulong searchPath, int pid, string dllPath, TargetArch target)
        {
            UIntPtr written;

            byte[] pathSlot = BitConverter.GetBytes(searchPath);
            if (!Native.WriteProcessMemory(process, new IntPtr((long)(remoteBase + (ulong)SearchPathSlotOffset)),
                                           pathSlot, (UIntPtr)pathSlot.Length, out written))
            {
                return InjectResult.Failure("WriteProcessMemory failed: " + LastErrorHint());
            }

            byte[] empty = new byte[12];
            if (!Native.WriteProcessMemory(process, new IntPtr((long)(remoteBase + (ulong)HandleOffset)),
                                           empty, (UIntPtr)empty.Length, out written))
            {
                return InjectResult.Failure("WriteProcessMemory failed: " + LastErrorHint());
            }

            IntPtr startAddress = new IntPtr((long)(remoteBase + (ulong)CodeOffset));
            uint threadId;
            IntPtr thread = Native.CreateRemoteThread(process, IntPtr.Zero, UIntPtr.Zero, startAddress, IntPtr.Zero, 0, out threadId);
            if (thread == IntPtr.Zero)
            {
                return InjectResult.Failure("CreateRemoteThread failed: " + LastErrorHint());
            }

            try
            {
                uint wait = Native.WaitForSingleObject(thread, 15000);
                if (wait == Native.WAIT_TIMEOUT)
                {
                    return InjectResult.Failure("Timed out waiting for LdrLoadDll. The target is probably stuck in"
                                                + " DllMain, or it crashed while loading the image.");
                }
                if (wait != Native.WAIT_OBJECT_0)
                {
                    return InjectResult.Failure("WaitForSingleObject failed: " + LastErrorHint());
                }

                var resultBytes = new byte[12];
                UIntPtr read;
                if (!Native.ReadProcessMemory(process, new IntPtr((long)(remoteBase + (ulong)HandleOffset)),
                                              resultBytes, (UIntPtr)resultBytes.Length, out read))
                {
                    return InjectResult.Failure("The remote thread finished but its result could not be read: "
                                                + LastErrorHint());
                }

                ulong moduleBase = arch == TargetArch.X64
                    ? BitConverter.ToUInt64(resultBytes, 0)
                    : BitConverter.ToUInt32(resultBytes, 0);
                int status = BitConverter.ToInt32(resultBytes, 8);

                if (status < 0)
                {
                    return InjectResult.Failure(BuildStatusMessage(status, dllPath), status);
                }
                if (moduleBase == 0)
                {
                    return InjectResult.Failure("The loader reported success but returned no module handle.");
                }

                return InjectResult.Success("Injected " + Path.GetFileName(dllPath) + " into PID " + pid
                                            + " (" + ArchText(target) + "). Module base 0x"
                                            + moduleBase.ToString("X") + ".");
            }
            finally
            {
                Native.CloseHandle(thread);
            }
        }

        private static string BuildStatusMessage(int status, string dllPath)
        {
            string message = "LdrLoadDll failed with NTSTATUS 0x" + ((uint)status).ToString("X8")
                             + ": " + DescribeStatus(status) + ".";
            if (status == StatusDllNotFound)
            {
                message += MissingDependencyHint(dllPath);
            }

            return message;
        }

        /// <summary>Names the imports that cannot be found from the DLL's likely search paths.</summary>
        private static string MissingDependencyHint(string dllPath)
        {
            List<string> imports = PeImports.Read(dllPath);
            if (imports.Count == 0) return string.Empty;

            var directories = new List<string>();
            string ownDirectory = Path.GetDirectoryName(dllPath);
            if (!string.IsNullOrEmpty(ownDirectory)) directories.Add(ownDirectory);
            directories.Add(Environment.SystemDirectory);
            directories.Add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));

            string pathVariable = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            foreach (string part in pathVariable.Split(';'))
            {
                string directory = part.Trim();
                if (directory.Length > 0) directories.Add(directory);
            }

            var missing = new List<string>();
            foreach (string name in imports)
            {
                if (name.StartsWith("api-ms-win-", StringComparison.OrdinalIgnoreCase)) continue;
                if (name.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase)) continue;

                bool found = false;
                foreach (string directory in directories)
                {
                    try
                    {
                        if (File.Exists(Path.Combine(directory, name)))
                        {
                            found = true;
                            break;
                        }
                    }
                    catch (Exception)
                    {
                    }
                }

                if (!found) missing.Add(name);
            }

            if (missing.Count == 0)
            {
                return " Its imported DLLs are present, so one of them is probably failing to load itself.";
            }

            return " Missing: " + string.Join(", ", missing.ToArray()) + ".";
        }

        /// <summary>
        /// Builds the page written into the target: DLL name, a UNICODE_STRING describing it, the
        /// output handle/status slots, the search flags, and the stub that calls LdrLoadDll.
        /// </summary>
        private static byte[] BuildPage(TargetArch arch, ulong remoteBase, string dllPath, IntPtr ldrLoadDll)
        {
            var page = new byte[PageSize];

            byte[] pathBytes = Encoding.Unicode.GetBytes(dllPath);
            Buffer.BlockCopy(pathBytes, 0, page, PathOffset, pathBytes.Length);

            // The DLL's folder is used as the search path on the second load attempt.
            string directory = Path.GetDirectoryName(dllPath) ?? string.Empty;
            byte[] directoryBytes = Encoding.Unicode.GetBytes(directory);
            if (directoryBytes.Length + 2 <= DirectoryCapacity)
            {
                Buffer.BlockCopy(directoryBytes, 0, page, DirectoryOffset, directoryBytes.Length);
            }

            // UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; }
            ushort length = (ushort)pathBytes.Length;
            ushort maximumLength = (ushort)(pathBytes.Length + sizeof(char));
            page[UnicodeStringOffset] = (byte)(length & 0xFF);
            page[UnicodeStringOffset + 1] = (byte)(length >> 8);
            page[UnicodeStringOffset + 2] = (byte)(maximumLength & 0xFF);
            page[UnicodeStringOffset + 3] = (byte)(maximumLength >> 8);

            ulong pathAddress = remoteBase + (ulong)PathOffset;
            if (arch == TargetArch.X64)
            {
                Buffer.BlockCopy(BitConverter.GetBytes(pathAddress), 0, page, UnicodeStringOffset + 8, 8);
            }
            else
            {
                Buffer.BlockCopy(BitConverter.GetBytes((uint)pathAddress), 0, page, UnicodeStringOffset + 4, 4);
            }

            byte[] code = BuildThreadCode(arch, remoteBase, ldrLoadDll);
            Buffer.BlockCopy(code, 0, page, CodeOffset, code.Length);
            return page;
        }

        /// <summary>
        /// The stub: LdrLoadDll(NULL, &amp;Flags, &amp;DllName, &amp;DllHandle) followed by storing the
        /// NTSTATUS. Hand assembled for both architectures because the target needs native code.
        /// </summary>
        private static byte[] BuildThreadCode(TargetArch arch, ulong remoteBase, IntPtr ldrLoadDll)
        {
            ulong unicodeString = remoteBase + (ulong)UnicodeStringOffset;
            ulong handle = remoteBase + (ulong)HandleOffset;
            ulong status = remoteBase + (ulong)StatusOffset;
            ulong flags = remoteBase + (ulong)FlagsOffset;
            ulong searchPathSlot = remoteBase + (ulong)SearchPathSlotOffset;
            var code = new List<byte>(64);

            if (arch == TargetArch.X64)
            {
                code.AddRange(new byte[] { 0x48, 0x83, 0xEC, 0x28 });   // sub rsp, 28h   (shadow space + align)
                code.AddRange(new byte[] { 0x48, 0xB8 });               // mov rax, &SearchPathSlot
                code.AddRange(BitConverter.GetBytes(searchPathSlot));
                code.AddRange(new byte[] { 0x48, 0x8B, 0x08 });         // mov rcx, [rax]  DllPath
                code.AddRange(new byte[] { 0x48, 0xBA });               // mov rdx, &DllCharacteristics
                code.AddRange(BitConverter.GetBytes(flags));
                code.AddRange(new byte[] { 0x49, 0xB8 });               // mov r8, &DllName
                code.AddRange(BitConverter.GetBytes(unicodeString));
                code.AddRange(new byte[] { 0x49, 0xB9 });               // mov r9, &DllHandle
                code.AddRange(BitConverter.GetBytes(handle));
                code.AddRange(new byte[] { 0x48, 0xB8 });               // mov rax, LdrLoadDll
                code.AddRange(BitConverter.GetBytes((ulong)ldrLoadDll.ToInt64()));
                code.AddRange(new byte[] { 0xFF, 0xD0 });               // call rax
                code.AddRange(new byte[] { 0x48, 0xB9 });               // mov rcx, &Status
                code.AddRange(BitConverter.GetBytes(status));
                code.AddRange(new byte[] { 0x89, 0x01 });               // mov [rcx], eax
                code.AddRange(new byte[] { 0x48, 0x83, 0xC4, 0x28 });   // add rsp, 28h
                code.AddRange(new byte[] { 0xC3 });                     // ret
            }
            else
            {
                // stdcall arguments are pushed right to left: DllHandle, DllName, flags, path.
                code.AddRange(new byte[] { 0x68 });                     // push &DllHandle
                code.AddRange(BitConverter.GetBytes((uint)handle));
                code.AddRange(new byte[] { 0x68 });                     // push &DllName
                code.AddRange(BitConverter.GetBytes((uint)unicodeString));
                code.AddRange(new byte[] { 0x68 });                     // push &DllCharacteristics
                code.AddRange(BitConverter.GetBytes((uint)flags));
                code.AddRange(new byte[] { 0xFF, 0x35 });               // push dword ptr [&SearchPathSlot]
                code.AddRange(BitConverter.GetBytes((uint)searchPathSlot));
                code.AddRange(new byte[] { 0xB8 });                     // mov eax, LdrLoadDll
                code.AddRange(BitConverter.GetBytes((uint)ldrLoadDll.ToInt64()));
                code.AddRange(new byte[] { 0xFF, 0xD0 });               // call eax
                code.AddRange(new byte[] { 0xA3 });                     // mov [Status], eax
                code.AddRange(BitConverter.GetBytes((uint)status));
                code.AddRange(new byte[] { 0xC2, 0x04, 0x00 });         // ret 4 (stdcall thread start)
            }

            return code.ToArray();
        }

        private static string DescribeStatus(int status)
        {
            switch (unchecked((uint)status))
            {
                case 0xC0000135: return "the DLL or one of its dependencies could not be found";
                case 0xC0000142: return "DllMain returned FALSE, so initialization failed";
                case 0xC000007B: return "the image is invalid for this process (wrong architecture or a corrupt DLL)";
                case 0xC0000139: return "a required export was not found in one of the dependencies";
                case 0xC000036B: return "the image could not be mapped (address conflict)";
                case 0xC0000005: return "access violation while loading the image";
                default: return "the loader rejected the image";
            }
        }

        private static string LastErrorHint()
        {
            int code = Marshal.GetLastWin32Error();
            if (code == 0) return "No error information.";
            return new Win32Exception(code).Message + " (Win32 error " + code + ").";
        }
    }

    internal sealed class PeImage
    {
        public TargetArch Arch;
        public bool IsPe;
        public bool IsDll;
    }

    /// <summary>Reads the PE header so bad images and architecture mismatches are reported early.</summary>
    internal static class PeFile
    {
        private const ushort ImageFileDll = 0x2000;

        public static PeImage Read(string path)
        {
            var image = new PeImage();
            image.Arch = TargetArch.Unknown;

            try
            {
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var reader = new BinaryReader(stream))
                {
                    if (stream.Length < 0x40) return image;
                    if (reader.ReadUInt16() != 0x5A4D) return image; // "MZ"

                    stream.Position = 0x3C;
                    int peOffset = reader.ReadInt32();
                    if (peOffset <= 0 || peOffset + 0x18 > stream.Length) return image;

                    stream.Position = peOffset;
                    if (reader.ReadUInt32() != 0x00004550) return image; // "PE\0\0"
                    image.IsPe = true;

                    ushort machine = reader.ReadUInt16();
                    switch (machine)
                    {
                        case 0x014C: image.Arch = TargetArch.X86; break;
                        case 0x8664: image.Arch = TargetArch.X64; break;
                        case 0xAA64: image.Arch = TargetArch.Arm64; break;
                        case 0x01C4: image.Arch = TargetArch.Arm32; break;
                    }

                    // IMAGE_FILE_HEADER.Characteristics sits 18 bytes into the COFF header.
                    stream.Position = peOffset + 4 + 18;
                    ushort characteristics = reader.ReadUInt16();
                    image.IsDll = (characteristics & ImageFileDll) != 0;

                    return image;
                }
            }
            catch (Exception)
            {
                return image;
            }
        }
    }
}
