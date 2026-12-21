// Только для одноразовой Windows. Проверяются пустые контрольные файлы стенда.
using System;
using System.IO;
using System.Security.Principal;
using System.Security.AccessControl;
using System.ServiceProcess;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

class RelayFileTrial : ServiceBase
{
    static string root = AppDomain.CurrentDomain.BaseDirectory;
    static string name = Path.GetFileNameWithoutExtension(Environment.GetCommandLineArgs()[0]);

    static string Access(string path, FileAccess access)
    {
        try {
            using (File.Open(path, FileMode.Open, access, FileShare.ReadWrite)) { return "+"; }
        }
        catch (UnauthorizedAccessException) { return "-"; }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share,
                                            IntPtr acl, uint mode, uint flags, IntPtr template);
    static string ChangeAccess(string path)
    {
        // Только запрос права WRITE_DAC. Не меняем разрешения файла.
        using (var handle = CreateFile(path, 0x40000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (!handle.IsInvalid) return "+";
            if (Marshal.GetLastWin32Error() == 5) return "-";
            throw new IOException("Не удалось проверить разрешения");
        }
    }

    static void CreateProtected(string path, SecurityIdentifier relay)
    {
        // Список доступа действует с момента создания. Отдельного окна для исправления прав нет.
        var acl = new FileSecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (var id in new [] { "S-1-5-18", "S-1-5-32-544" })
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(id),
                FileSystemRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(relay,
            FileSystemRights.Modify | FileSystemRights.Synchronize, AccessControlType.Allow));
        // OWNER RIGHTS. Лишь чтение списка доступа по факту владения.
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-3-4"),
            FileSystemRights.ReadPermissions, AccessControlType.Allow));
        using (new FileStream(path, FileMode.CreateNew, FileSystemRights.Write,
                               FileShare.None, 4096, FileOptions.None, acl)) { }
    }

    protected override void OnStart(string[] args)
    {
        using (WindowsIdentity me = WindowsIdentity.GetCurrent()) {
            SecurityIdentifier sid = (SecurityIdentifier)new NTAccount("NT SERVICE", name)
                .Translate(typeof(SecurityIdentifier));
            if (new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator)
                || (me.User != sid && !new WindowsPrincipal(me).IsInRole(sid)))
                throw new InvalidOperationException("Неверная роль");
            string result = me.User.Value == "S-1-5-19" ? "shared" : "virtual";
            foreach (string marker in new string[] {"control", "protected", "created", "explicit"}) {
                string path = Path.Combine(root, "data", marker);
                if (marker == "created" && name.EndsWith("Relay"))
                    using (File.Create(path)) { }
                if (marker == "explicit" && name.EndsWith("Relay"))
                    CreateProtected(path, sid);
                result += " " + Access(path, FileAccess.Read) + Access(path, FileAccess.Write) + ChangeAccess(path);
            }
            File.WriteAllText(Path.Combine(root, name + ".result"), result);
        }
    }

    public static void Main()
    {
        Run(new RelayFileTrial {ServiceName = name});
    }
}
