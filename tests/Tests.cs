// 使い方: Tests.exe logic | net <アダプター名> | gui <アダプター名> | shots <出力先> | update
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
        foreach (string ip in new[] { "192.168.1.0", "192.168.1.255", "127.0.0.1", "224.0.0.1", "0.0.0.1" }) Eq(true, Core.Check(P(ip, "24", "", "", "", false)) != null, "unusable ip " + ip);
        Eq(null, Core.Check(P("10.0.1.0", "16", "10.0.0.1", "", "", false)), "x.x.1.0 is a host in /16");
        Eq(null, Core.Check(P("10.0.0.0", "31", "10.0.0.1", "", "", false)), "/31");
        Eq(true, Core.Check(P("192.168.1.5", "24", "192.168.1.255", "", "", false)) != null, "broadcast gateway");
        Eq(1, Core.Commands(1, Core.ToState(P("", "", "", "", "", true)), true).Count, "already dhcp");

        Eq(true, Core.IsVpn((NetworkInterfaceType)53, "CloudflareWARP", "Cloudflare WARP Interface Tunnel"), "WARP is hidden");
        Eq(true, Core.IsVpn(NetworkInterfaceType.Ethernet, "OpenVPN TAP-Windows6", "TAP-Windows Adapter V9"), "TAP is hidden");
        Eq(false, Core.IsVpn(NetworkInterfaceType.Wireless80211, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz"), "Wi-Fi is listed");
        Eq(false, Core.IsVpn(NetworkInterfaceType.Ethernet, "イーサネット 2", "Realtek USB GbE Family Controller"), "USB LAN is listed");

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
        Core.Apply(a.Id, Core.ToState(P("10.77.0.5", "24", "10.77.0.1", "10.77.0.1", "1.1.1.1", false)));
        NetState s = Core.Read(a.Id);
        Eq(false, s.Dhcp, "static mode");
        Eq("10.77.0.5|255.255.255.0|10.77.0.1|10.77.0.1,1.1.1.1", s.Ips.Single() + "|" + s.Masks.Single() + "|" + s.Gateways.Single() + "|" + string.Join(",", s.Dns), "static values");
        Eq(true, Has(name, "10.77.0.5"), "static address active");
        Core.Apply(a.Id, Core.ToState(P("10.78.0.9", "255.255.0.0", "", "", "", false)));
        s = Core.Read(a.Id);
        Eq("10.78.0.9|255.255.0.0|0|0", s.Ips.Single() + "|" + s.Masks.Single() + "|" + s.Gateways.Length + "|" + s.Dns.Length, "second static, old values cleared");
        Eq(true, Has(name, "10.78.0.9"), "second address active");
        Core.Apply(a.Id, Core.ToState(P("", "", "", "", "", true)));
        s = Core.Read(a.Id);
        Eq("True|0", s.Dhcp + "|" + s.Dns.Length, "dhcp");
        Core.Apply(a.Id, Core.ToState(P("", "", "", "", "", true)));
        Eq(true, Core.Read(a.Id).Dhcp, "dhcp twice");
        WithDnsGuard(a.Id, delegate { 
            NetState d = Core.ToState(P("", "", "", "", "", true));
            Core.Apply(a.Id, d);
            Thread.Sleep(200);
            Eq(false, Core.DnsMatches(a.Id, d), "dhcp again under a VPN: no error, dns reported");
        });
        Core.Apply(a.Id, Core.ToState(P("", "", "", "", "", true)));
        Eq(true, Core.DnsMatches(a.Id, Core.ToState(P("", "", "", "", "", true))), "dns is reset after the VPN stops");
        Core.Apply(a.Id, before);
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

    // WARPのように、DNSを書き戻し続けるソフトがいる状態を再現する
    static void WithDnsGuard(string id, Action act)
    {
        const string key = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\";
        bool stop = false;
        Thread t = new Thread(delegate()
        {
            using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(key + id, true))
                while (!stop) { k.SetValue("NameServer", "127.0.2.2,127.0.2.3"); Thread.Sleep(20); }
        });
        t.Start();
        try { act(); }
        finally { stop = true; t.Join(); }
    }

    static readonly string Cfg = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "profiles.xml");

    static void Click(MainForm m, Button b, string expect)
    {
        var w = System.Diagnostics.Stopwatch.StartNew();
        b.PerformClick();
        long click = w.ElapsedMilliseconds, last = click, gap = 0;
        Eq(true, Field<bool>(m, "busy"), "busy while switching");
        m.Close(); // 切り替え中の終了は後回しになる
        Eq(false, m.IsDisposed, "not closed while switching");
        typeof(MainForm).GetField("closeLater", BindingFlags.NonPublic | BindingFlags.Instance).SetValue(m, false);
        while (Field<bool>(m, "busy") && w.ElapsedMilliseconds < 60000)
        {
            Application.DoEvents();
            gap = Math.Max(gap, w.ElapsedMilliseconds - last);
            last = w.ElapsedMilliseconds;
            Thread.Sleep(20);
        }
        // 切り替え全体は数秒かかる。その間、画面が長く止まらないこと
        Console.WriteLine("click " + click + " ms, longest pause " + gap + " ms, total " + w.ElapsedMilliseconds + " ms");
        Eq(true, gap < 2000 && click < w.ElapsedMilliseconds / 2, "window stays responsive");
        Eq(expect, Field<Label>(m, "status").Text, "result message");
    }

    // 画面のボタンから切り替え、元に戻す。設定ファイルの保護も確認する
    static void Gui(string name)
    {
        string notice;
        string id = Find(name).Id;
        NetState before = Core.Read(id);
        File.WriteAllText(Cfg, "<Config><AdapterId>" + id + "</AdapterId><AutoUpdate>false</AutoUpdate><Profiles><Profile><Name>A</Name><Ip>10.79.0.5</Ip><Mask>255.255.255.0</Mask></Profile></Profiles></Config>");
        using (MainForm m = new MainForm())
        {
            m.Show();
            for (int i = 0; i < 20; i++) { Application.DoEvents(); Thread.Sleep(50); } // 起動直後の描画を済ませる
            Click(m, (Button)Field<FlowLayoutPanel>(m, "flow").Controls[0], "切り替えました: A");
            Eq("10.79.0.5", Core.Read(id).Ips.Single(), "switched from the window");
            Click(m, Field<Button>(m, "undo"), "切り替えました: 直前の設定");
            WithDnsGuard(id, delegate { Click(m, (Button)Field<FlowLayoutPanel>(m, "flow").Controls[0], "切り替えました: A\r\nDNSはVPNなど他のソフトが管理中のため、そのままです。"); });
            Eq("10.79.0.5", Core.Read(id).Ips.Single(), "switched although another program keeps its DNS");
            Click(m, Field<Button>(m, "undo"), "切り替えました: 直前の設定");
            Eq(before.Dhcp + "|" + string.Join(",", before.Ips), Core.Read(id).Dhcp + "|" + string.Join(",", Core.Read(id).Ips), "undone from the window");
        }
        File.WriteAllText(Cfg, "<Config><AdapterId>{gone}</AdapterId><AutoUpdate>false</AutoUpdate></Config>");
        using (MainForm m = new MainForm()) Eq(-1, Field<ComboBox>(m, "combo").SelectedIndex, "missing adapter is not replaced by another");

        Config c = Store.Load(out notice);
        c.AdapterId = "one"; Store.Save(c);
        c.AdapterId = "two"; Store.Save(c);
        Eq("two", Store.Load(out notice).AdapterId, "saved");
        File.WriteAllText(Cfg, "<Config><Adap");
        Eq("one", Store.Load(out notice).AdapterId, "broken file falls back to the backup");
        Eq(true, notice != null, "user is told");
        Eq("one", Store.Load(out notice).AdapterId, "recovery is kept for the next start");
        Eq(null, notice, "told only once");
        File.WriteAllText(Cfg, "");
        File.WriteAllText(Cfg + ".bak", "x");
        Eq(1, Store.Load(out notice).Profiles.Count, "both broken: defaults");
        foreach (string f in Directory.GetFiles(Path.GetDirectoryName(Cfg), "profiles.xml*")) File.Delete(f);
    }

    // 説明書用の画面。値は架空の例
    static void Shots(string dir, float factor)
    {
        UI.Init();
        UI.Factor = factor;
        Directory.CreateDirectory(dir);
        File.WriteAllText(Cfg, "<Config><AutoUpdate>false</AutoUpdate><Profiles><Profile><Name>自動取得</Name><Dhcp>true</Dhcp></Profile><Profile><Name>医局</Name><Ip>192.168.1.50</Ip></Profile><Profile><Name>機器設定用</Name><Ip>192.168.0.10</Ip></Profile></Profiles></Config>");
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
        File.Delete(Cfg);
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
        Application.EnableVisualStyles();
        try
        {
            if (a[0] == "logic") Logic();
            else if (a[0] == "net") Net(a[1]);
            else if (a[0] == "gui") Gui(a[1]);
            else if (a[0] == "shots") { Shots(a[1], 1); Shots(Path.Combine(a[1], "150"), 1.5f); }
            else if (a[0] == "update") Update();
            else return 2;
            return 0;
        }
        catch (Exception e) { Console.WriteLine(e); return 1; }
    }
}
