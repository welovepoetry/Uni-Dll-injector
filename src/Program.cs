using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace UniInjector
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            if (args != null && args.Length > 0)
            {
                string mode = args[0].TrimStart('-', '/').ToLowerInvariant();
                if (mode == "inject" || mode == "list" || mode == "selftest")
                {
                    return RunCommandLine(args);
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            return 0;
        }

        private static int RunCommandLine(string[] args)
        {
            string mode = args[0].TrimStart('-', '/').ToLowerInvariant();
            if (mode == "list") return ListProcesses();
            if (mode == "selftest") return SelfTest();

            int pid = 0;
            string dllPath = null;
            string outFile = null;

            for (int i = 1; i < args.Length; i++)
            {
                string arg = args[i].ToLowerInvariant();
                if ((arg == "--pid" || arg == "/pid") && i + 1 < args.Length)
                {
                    int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out pid);
                }
                else if ((arg == "--dll" || arg == "/dll") && i + 1 < args.Length)
                {
                    dllPath = args[++i];
                }
                else if ((arg == "--out" || arg == "/out") && i + 1 < args.Length)
                {
                    outFile = args[++i];
                }
            }

            InjectResult result;
            if (pid <= 0)
            {
                result = InjectResult.Failure("A target process id is required (--pid <id>).");
            }
            else if (string.IsNullOrEmpty(dllPath))
            {
                result = InjectResult.Failure("A DLL path is required (--dll <path>).");
            }
            else
            {
                result = CrossArch.Run(pid, dllPath);
            }

            if (!string.IsNullOrEmpty(outFile))
            {
                // The GUI reads the raw message from the helper's result file.
                try
                {
                    File.WriteAllText(outFile, result.Message, Encoding.UTF8);
                }
                catch (Exception)
                {
                }
            }

            Emit((result.Ok ? "OK: " : "ERROR: ") + result.Message, null);
            return result.Ok ? 0 : 1;
        }

        private static int ListProcesses()
        {
            var builder = new StringBuilder();
            builder.AppendLine("PID\tARCH\tSESSION\tNAME\tPATH");
            foreach (ProcessEntry entry in ProcessList.Get())
            {
                builder.AppendLine(entry.Pid + "\t" + entry.ArchText + "\t" + entry.Session + "\t"
                                   + entry.Name + "\t" + entry.Path);
            }

            Emit(builder.ToString(), null);
            return 0;
        }

        private static int SelfTest()
        {
            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                using (var form = new MainForm())
                {
                    form.Show();
                    Application.DoEvents();
                    int count = form.ListedProcessCount;
                    form.Close();
                    Emit("OK: window created, " + count + " processes listed.", null);
                    return count > 0 ? 0 : 1;
                }
            }
            catch (Exception ex)
            {
                Emit("ERROR: " + ex, null);
                return 1;
            }
        }

        private static void Emit(string message, string outFile)
        {
            if (!string.IsNullOrEmpty(outFile))
            {
                try
                {
                    File.WriteAllText(outFile, message, Encoding.UTF8);
                }
                catch (Exception)
                {
                }
            }

            try
            {
                Console.Out.WriteLine(message);
                Console.Out.Flush();
            }
            catch (Exception)
            {
            }
        }
    }
}
