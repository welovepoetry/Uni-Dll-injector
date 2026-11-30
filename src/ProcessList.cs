using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;

namespace UniInjector
{
    internal sealed class ProcessEntry
    {
        public int Pid;
        public string Name;
        public TargetArch Arch;
        public int Session;
        public string Path;

        public string ArchText
        {
            get { return Injector.ArchText(Arch); }
        }
    }

    internal static class ProcessList
    {
        public static List<ProcessEntry> Get()
        {
            var entries = new List<ProcessEntry>();

            Process[] processes;
            try
            {
                processes = Process.GetProcesses();
            }
            catch (Exception)
            {
                return entries;
            }

            foreach (Process process in processes)
            {
                try
                {
                    int pid = process.Id;
                    if (pid <= 4) continue; // Idle and System cannot be injected.

                    var entry = new ProcessEntry();
                    entry.Pid = pid;
                    entry.Name = SafeName(process);
                    entry.Session = SafeSession(process);
                    entry.Arch = Injector.GetArch(pid);
                    entry.Path = SafePath(process);
                    entries.Add(entry);
                }
                catch (Exception)
                {
                }
                finally
                {
                    process.Dispose();
                }
            }

            entries.Sort(delegate(ProcessEntry a, ProcessEntry b)
            {
                int byName = string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
                return byName != 0 ? byName : a.Pid.CompareTo(b.Pid);
            });
            return entries;
        }

        public static bool Matches(ProcessEntry entry, string query)
        {
            if (entry == null) return false;
            query = (query ?? string.Empty).Trim();
            if (query.Length == 0) return true;

            if (entry.Name != null && entry.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (entry.Path != null && entry.Path.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return entry.Pid.ToString(CultureInfo.InvariantCulture).IndexOf(query, StringComparison.Ordinal) >= 0;
        }

        private static string SafeName(Process process)
        {
            try
            {
                return process.ProcessName;
            }
            catch (Exception)
            {
                return "(unknown)";
            }
        }

        private static int SafeSession(Process process)
        {
            try
            {
                return process.SessionId;
            }
            catch (Exception)
            {
                return -1;
            }
        }

        private static string SafePath(Process process)
        {
            try
            {
                return process.MainModule.FileName;
            }
            catch (Exception)
            {
                return "(access denied)";
            }
        }
    }

    /// <summary>
    /// Runs the injection in the build whose architecture matches the target: in-process when it
    /// matches, otherwise through the sibling helper executable.
    /// </summary>
    internal static class CrossArch
    {
        private const int HelperTimeoutMs = 30000;

        public static InjectResult Run(int pid, string dllPath)
        {
            TargetArch target = Injector.GetArch(pid);
            TargetArch self = Injector.CurrentArch;

            if (target == TargetArch.Unknown || target == self)
            {
                return Injector.Inject(pid, dllPath);
            }

            if (target == TargetArch.Arm64)
            {
                return InjectResult.Failure("PID " + pid + " is an ARM64 process. This injector only handles x86 and x64 targets.");
            }

            string helper = FindHelper(target);
            if (helper == null)
            {
                return InjectResult.Failure("PID " + pid + " is " + Injector.ArchText(target) + ", which needs the "
                                            + Injector.ArchText(target) + " helper build (" + HelperName(target)
                                            + ") next to the injector. It is missing - rebuild with build.ps1.");
            }

            return RunHelper(helper, pid, dllPath, target);
        }

        private static InjectResult RunHelper(string helper, int pid, string dllPath, TargetArch target)
        {
            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(dllPath.Trim().Trim('"'));
            }
            catch (Exception ex)
            {
                return InjectResult.Failure("Invalid DLL path: " + ex.Message);
            }

            string outFile = Path.Combine(Path.GetTempPath(), "uniinject-" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                var start = new ProcessStartInfo(helper);
                start.Arguments = "--inject --pid " + pid.ToString(CultureInfo.InvariantCulture)
                                  + " --dll \"" + fullPath + "\" --out \"" + outFile + "\"";
                start.UseShellExecute = false;
                start.CreateNoWindow = true;
                start.RedirectStandardOutput = true;

                using (Process process = Process.Start(start))
                {
                    if (process == null)
                    {
                        return InjectResult.Failure("Could not start the " + Injector.ArchText(target) + " helper.");
                    }

                    string stdout = process.StandardOutput.ReadToEnd();
                    if (!process.WaitForExit(HelperTimeoutMs))
                    {
                        try { process.Kill(); } catch (Exception) { }
                        return InjectResult.Failure("The " + Injector.ArchText(target) + " helper did not finish within "
                                                    + (HelperTimeoutMs / 1000) + " seconds.");
                    }

                    string message = string.Empty;
                    try
                    {
                        if (File.Exists(outFile)) message = File.ReadAllText(outFile).Trim();
                    }
                    catch (Exception)
                    {
                    }
                    if (message.Length == 0) message = (stdout ?? string.Empty).Trim();
                    if (message.StartsWith("OK: ", StringComparison.OrdinalIgnoreCase) ||
                        message.StartsWith("ERROR: ", StringComparison.OrdinalIgnoreCase))
                    {
                        message = message.Substring(5).Trim();
                    }
                    if (message.Length == 0)
                    {
                        message = process.ExitCode == 0
                            ? "Injected into PID " + pid + "."
                            : "The helper failed with exit code " + process.ExitCode + ".";
                    }

                    return process.ExitCode == 0 ? InjectResult.Success(message) : InjectResult.Failure(message);
                }
            }
            catch (Exception ex)
            {
                return InjectResult.Failure("Could not start the helper " + Path.GetFileName(helper) + ": " + ex.Message);
            }
            finally
            {
                try
                {
                    if (File.Exists(outFile)) File.Delete(outFile);
                }
                catch (Exception)
                {
                }
            }
        }

        private static string HelperName(TargetArch target)
        {
            return target == TargetArch.X86 ? "UniInjector.x86.exe" : "UniInjector.exe";
        }

        private static string FindHelper(TargetArch target)
        {
            string directory = AppDomain.CurrentDomain.BaseDirectory;
            string preferred = Path.Combine(directory, HelperName(target));
            if (File.Exists(preferred)) return preferred;

            string alternate = Path.Combine(directory, target == TargetArch.X86 ? "UniInjector.exe" : "UniInjector.x86.exe");
            if (File.Exists(alternate) && !string.Equals(Path.GetFullPath(alternate), Path.GetFullPath(Helpers.CurrentExe), StringComparison.OrdinalIgnoreCase))
            {
                return alternate;
            }

            return null;
        }
    }

    internal static class Helpers
    {
        public static string CurrentExe
        {
            get
            {
                try
                {
                    return Process.GetCurrentProcess().MainModule.FileName;
                }
                catch (Exception)
                {
                    return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "UniInjector.exe");
                }
            }
        }
    }
}
