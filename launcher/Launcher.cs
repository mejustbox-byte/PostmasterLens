// PostmasterLens.exe — оболочка: выполняет встроенный PostmasterLens.ps1 внутри процесса
// (Windows PowerShell 5.1 / .NET Framework 4.x). Собирается скриптом Build-Exe.ps1
// стандартным компилятором Windows (csc.exe из .NET Framework), без интернета и сторонних утилит.
// Код скрипта внутри exe тот же, что в PostmasterLens.ps1 (SHA256 скрипта выводится при сборке).
using System;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;
using System.Management.Automation;
using System.Management.Automation.Runspaces;

[assembly: AssemblyTitle("APP-PostmasterLens")]
[assembly: AssemblyDescription("Расследование почтовых инцидентов и Threat Hunting в MS Exchange")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        string script;
        using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("PostmasterLens.ps1"))
        using (StreamReader r = new StreamReader(s, Encoding.UTF8, true))
        {
            script = r.ReadToEnd();
        }

        try
        {
            InitialSessionState iss = InitialSessionState.CreateDefault();
            // Import-PSSession создаёт временный модуль на диске: без Bypass его заблокирует политика выполнения
            iss.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.Bypass;
            using (Runspace rs = RunspaceFactory.CreateRunspace(iss))
            {
                rs.ApartmentState = System.Threading.ApartmentState.STA;
                rs.ThreadOptions = PSThreadOptions.UseCurrentThread;
                rs.Open();
                using (PowerShell ps = PowerShell.Create())
                {
                    ps.Runspace = rs;
                    ps.AddScript(script);
                    ps.Invoke();
                    if (ps.Streams.Error.Count > 0)
                    {
                        StringBuilder sb = new StringBuilder();
                        foreach (ErrorRecord e in ps.Streams.Error) { sb.AppendLine(DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss") + "  " + e.ToString()); }
                        try
                        {
                            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "PostmasterLens");
                            Directory.CreateDirectory(dir);
                            File.AppendAllText(Path.Combine(dir, "exe_errors.txt"), sb.ToString(), Encoding.UTF8);
                        }
                        catch { }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.ToString(), "PostmasterLens", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        return 0;
    }
}
