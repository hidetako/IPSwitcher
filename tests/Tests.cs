// 使い方: Tests.exe logic | net <アダプター名> | shots <出力先> | update
using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

static class Tests
{
    static void Eq(object want, object got, string what)
    {
        if (!Equals(want, got)) throw new Exception("NG " + what + ": want=" + want + " got=" + got);
        Console.WriteLine("ok " + what);
    }

    static Profile P(string ip, string mask, string gw, string d1, string d2, bool dhcp)
    {
        return new Profile { Name = "x", Ip = ip, Mask = mask, Gateway = gw, Dns1 = d1, Dns2 = d2, Dhcp = dhcp };
    }

    static bool Throws(Action a) { try { a(); return false; } catch (Exception) { return true; } }

    static void Logic()
    {
        Eq("255.255.255.0", Core.ToMask("24"), "mask 24");
        Eq("255.255.254.0", Core.ToMask("/23"), "mask /23");
        Eq("255.255.0.0", Core.ToMask("255.255.0.0"), "mask dotted");
        foreach (string m in new[] { "0", "33", "255.0.255.0", "0.0.0.0", "abc", "" }) Eq(null, Core.ToMask(m), "bad mask '" + m + "'");
        Eq(null, Core.Check(P("192.168.1.5", "24", "192.168.1.1", "8.8.8.8", "", false)), "valid profile");
        Eq(true, Core.Check(P("192.168.1.5", "24", "192.168.2.1", "", "", false)) != null, "gateway outside");
        Eq(true, Core.Check(P("192.168.1.256", "24", "", "", "", false)) != null, "bad ip");
        Eq(true, Core.Check(P("", "", "", "", "1.1.1.1", true)) != null, "dns2 only");
        Eq(1, Core.Commands(1, Core.ToState(P("", "", "", "", "", true)), true).Count, "already dhcp");

        string hash = new string('a', 64);
        string json = "{\"tag_name\":\"v1.2.3\",\"assets\":[{\"name\":\"IPSwitcher-Setup-1.2.3.exe\",\"digest\":\"sha256:" + hash + "\",\"browser_download_url\":\"https://github.com/hidetako/IPSwitcher/releases/download/v1.2.3/IPSwitcher-Setup-1.2.3.exe\"}]}";
        ReleaseInfo r = Updater.Parse(json);
        Eq(new Version(1, 2, 3), r.Version, "release version");
        Eq(hash, r.Sha256, "release hash");
        Eq(true, new Version(1, 10, 0) > new Version(1, 9, 0), "version order");
        Eq(true, Throws(delegate { Updater.Parse(json.Replace("github.com/hidetako", "example.com/x")); }), "foreign url rejected");
        Eq(true, Throws(delegate { Updater.Parse(json.Replace("sha256:", "sha256:zz")); }), "bad hash rejected");
    }

    static NetworkInterface Find(string name) { return NetworkInterface.GetAllNetworkInterfaces().First(a => a.Name == name); }

    static bool Has(string name, string ip)
    {
        for (int i = 0; i < 20; i++)
        {
            if (Find(name).GetIPProperties().UnicastAddresses.Any(u => u.Address.ToString() == ip && u.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)) return true;
            Thread.Sleep(500);
        }
        return false;
    }

    // 実際のアダプターで 固定 -> 別の固定 -> DHCP -> 元に戻す を確認する
    static void Net(string name)
    {
        NetworkInterface a = Find(name);
        NetState before = Core.Read(a.Id);
        Core.Apply(a, Core.ToState(P("10.77.0.5", "24", "10.77.0.1", "10.77.0.1", "1.1.1.1", false)));
        NetState s = Core.Read(a.Id);
        Eq(false, s.Dhcp, "static mode");
        Eq("10.77.0.5|255.255.255.0|10.77.0.1|10.77.0.1,1.1.1.1", s.Ips.Single() + "|" + s.Masks.Single() + "|" + s.Gateways.Single() + "|" + string.Join(",", s.Dns), "static values");
        Eq(true, Has(name, "10.77.0.5"), "static address active");
        Core.Apply(a, Core.ToState(P("10.78.0.9", "255.255.0.0", "", "", "", false)));
        s = Core.Read(a.Id);
        Eq("10.78.0.9|255.255.0.0|0|0", s.Ips.Single() + "|" + s.Masks.Single() + "|" + s.Gateways.Length + "|" + s.Dns.Length, "second static, old values cleared");
        Eq(true, Has(name, "10.78.0.9"), "second address active");
        Core.Apply(a, Core.ToState(P("", "", "", "", "", true)));
        s = Core.Read(a.Id);
        Eq("True|0", s.Dhcp + "|" + s.Dns.Length, "dhcp");
        Core.Apply(a, Core.ToState(P("", "", "", "", "", true)));
        Eq(true, Core.Read(a.Id).Dhcp, "dhcp twice");
        Core.Apply(a, before);
        s = Core.Read(a.Id);
        Eq(before.Dhcp + "|" + string.Join(",", before.Ips) + "|" + string.Join(",", before.Dns), s.Dhcp + "|" + string.Join(",", s.Ips) + "|" + string.Join(",", s.Dns), "undo");
    }

    static T Field<T>(object o, string name)
    {
        return (T)o.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance).GetValue(o);
    }

    static void Shot(Form f, string file)
    {
        for (int i = 0; i < 10; i++) { Application.DoEvents(); Thread.Sleep(100); }
        using (Bitmap b = new Bitmap(f.Width, f.Height))
        {
            f.DrawToBitmap(b, new Rectangle(0, 0, f.Width, f.Height));
            b.Save(file);
        }
    }

    // 説明書用の画面。値は架空の例
    static void Shots(string dir)
    {
        Directory.CreateDirectory(dir);
        Application.EnableVisualStyles();
        string cfg = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "profiles.xml");
        File.WriteAllText(cfg, "<Config><AutoUpdate>false</AutoUpdate><Profiles><Profile><Name>自動取得</Name><Dhcp>true</Dhcp></Profile><Profile><Name>医局</Name><Ip>192.168.1.50</Ip></Profile><Profile><Name>機器設定用</Name><Ip>192.168.0.10</Ip></Profile></Profiles></Config>");
        using (MainForm m = new MainForm())
        {
            m.Show();
            ComboBox c = Field<ComboBox>(m, "combo");
            typeof(MainForm).GetField("loading", BindingFlags.NonPublic | BindingFlags.Instance).SetValue(m, true);
            c.Items.Clear();
            c.Items.Add("イーサネット  [接続中]");
            c.SelectedIndex = 0;
            Field<Label>(m, "current").Text = "方式: 固定\r\nIP: 192.168.1.50 / 255.255.255.0\r\nGW: 192.168.1.1\r\nDNS: 192.168.1.1";
            Label st = Field<Label>(m, "status");
            st.ForeColor = Color.DarkGreen;
            st.Text = "切り替えました: 医局";
            Field<Button>(m, "undo").Enabled = true;
            Shot(m, Path.Combine(dir, "main.png"));
        }
        using (EditForm e = new EditForm(new Profile { Name = "医局", Ip = "192.168.1.50", Mask = "255.255.255.0", Gateway = "192.168.1.1", Dns1 = "192.168.1.1" }))
        {
            e.Show();
            Shot(e, Path.Combine(dir, "edit.png"));
        }
        File.Delete(cfg);
    }

    // 公開済みリリースを実際に確認・取得・インストールする
    static void Update()
    {
        ReleaseInfo r = Updater.Latest();
        Console.WriteLine("latest " + r.Version);
        string f = Updater.Download(r);
        using (var p = Updater.Install(f))
        {
            Eq(true, p.WaitForExit(120000), "installer finished");
            Eq(0, p.ExitCode, "installer exit code");
        }
    }

    [STAThread]
    static int Main(string[] a)
    {
        try
        {
            if (a[0] == "logic") Logic();
            else if (a[0] == "net") Net(a[1]);
            else if (a[0] == "shots") Shots(a[1]);
            else if (a[0] == "update") Update();
            else return 2;
            return 0;
        }
        catch (Exception e) { Console.WriteLine(e); return 1; }
    }
}
