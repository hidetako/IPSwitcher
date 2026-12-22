// IP切替 - Windows標準のC#コンパイラ(C# 5)でビルドできます
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using System.Xml.Serialization;
using Microsoft.Win32;

[assembly: AssemblyTitle("IP切替")]
[assembly: AssemblyProduct("IPSwitcher")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

public class Profile
{
    public string Name = "", Ip = "", Mask = "", Gateway = "", Dns1 = "", Dns2 = "";
    public bool Dhcp;
}

public class Config
{
    public string AdapterId = "";
    public bool TopMost = true;
    public bool AutoUpdate = true;
    public List<Profile> Profiles = new List<Profile>();
}

// アダプター1つ分の設定値
public class NetState
{
    public bool Dhcp;
    public string[] Ips = new string[0], Masks = new string[0], Gateways = new string[0], Dns = new string[0];
}

public static class Core
{
    public static bool IsIPv4(string s)
    {
        if (s == null || !Regex.IsMatch(s, @"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")) return false;
        return s.Split('.').All(o => int.Parse(o) <= 255 && (o.Length == 1 || o[0] != '0'));
    }

    static uint ToUInt(string ip)
    {
        uint n = 0;
        foreach (string o in ip.Split('.')) n = n * 256 + uint.Parse(o);
        return n;
    }

    // 24, /24, 255.255.255.0 を 255.255.255.0 形式にする。不正なら null
    public static string ToMask(string s)
    {
        s = (s ?? "").Trim().TrimStart('/');
        uint m;
        if (Regex.IsMatch(s, "^[0-9]{1,2}$"))
        {
            int p = int.Parse(s);
            if (p < 1 || p > 32) return null;
            m = uint.MaxValue << (32 - p);
        }
        else
        {
            if (!IsIPv4(s)) return null;
            m = ToUInt(s);
            uint inv = ~m;
            if (m == 0 || (inv & (inv + 1)) != 0) return null;
        }
        return (m >> 24) + "." + ((m >> 16) & 255) + "." + ((m >> 8) & 255) + "." + (m & 255);
    }

    // 問題があればメッセージ、なければ null
    public static string Check(Profile p)
    {
        if (string.IsNullOrWhiteSpace(p.Name)) return "名前を入力してください。";
        if (p.Dns1 != "" && !IsIPv4(p.Dns1)) return "DNS 1の形式が正しくありません。";
        if (p.Dns2 != "" && !IsIPv4(p.Dns2)) return "DNS 2の形式が正しくありません。";
        if (p.Dns2 != "" && p.Dns1 == "") return "DNS 2だけの指定はできません。DNS 1に入力してください。";
        if (p.Dhcp) return null;
        if (!IsIPv4(p.Ip)) return "IPアドレスの形式が正しくありません。";
        string mask = ToMask(p.Mask);
        if (mask == null) return "サブネットマスクの形式が正しくありません。";
        if (p.Gateway != "")
        {
            if (!IsIPv4(p.Gateway)) return "ゲートウェイの形式が正しくありません。";
            if (p.Gateway == p.Ip) return "ゲートウェイがIPアドレスと同じです。";
            uint m = ToUInt(mask);
            if ((ToUInt(p.Ip) & m) != (ToUInt(p.Gateway) & m)) return "ゲートウェイがIPアドレスと同じネットワークにありません。";
        }
        return null;
    }

    public static NetState ToState(Profile p)
    {
        NetState s = new NetState();
        s.Dhcp = p.Dhcp;
        s.Dns = new[] { p.Dns1, p.Dns2 }.Where(x => x != "").ToArray();
        if (!p.Dhcp)
        {
            s.Ips = new[] { p.Ip };
            s.Masks = new[] { ToMask(p.Mask) };
            if (p.Gateway != "") s.Gateways = new[] { p.Gateway };
        }
        return s;
    }

    // 設定変更に必要な netsh の引数を順番に返す
    public static List<string> Commands(int index, NetState s, bool dhcpNow)
    {
        List<string> c = new List<string>();
        string setA = "interface ipv4 set address name=" + index, addA = "interface ipv4 add address name=" + index;
        string setD = "interface ipv4 set dnsservers name=" + index, addD = "interface ipv4 add dnsservers name=" + index;
        if (s.Dhcp)
        {
            // 既にDHCPのときに再指定すると netsh がエラーを返す
            if (!dhcpNow) c.Add(setA + " source=dhcp");
        }
        else
        {
            c.Add(setA + " source=static address=" + s.Ips[0] + " mask=" + s.Masks[0] + " gateway=" + (s.Gateways.Length > 0 ? s.Gateways[0] : "none"));
            for (int i = 1; i < s.Ips.Length; i++) c.Add(addA + " address=" + s.Ips[i] + " mask=" + s.Masks[i]);
            for (int i = 1; i < s.Gateways.Length; i++) c.Add(addA + " gateway=" + s.Gateways[i] + " gwmetric=1");
        }
        if (s.Dns.Length > 0)
        {
            c.Add(setD + " source=static address=" + s.Dns[0] + " validate=no");
            for (int i = 1; i < s.Dns.Length; i++) c.Add(addD + " address=" + s.Dns[i] + " index=" + (i + 1) + " validate=no");
        }
        else c.Add(setD + (s.Dhcp ? " source=dhcp" : " source=static address=none validate=no"));
        return c;
    }

    static string[] Clean(object v)
    {
        string[] a = v as string[];
        if (a == null) a = v is string ? new[] { (string)v } : new string[0];
        return a.Where(x => !string.IsNullOrEmpty(x) && x != "0.0.0.0").ToArray();
    }

    // レジストリの設定値を読む(ケーブルが抜けていても取得できる)
    public static NetState Read(string id)
    {
        using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + id))
        {
            if (k == null) throw new Exception("アダプターの設定が見つかりません。「再読込」を押してください。");
            NetState s = new NetState();
            s.Dhcp = Convert.ToInt32(k.GetValue("EnableDHCP", 0)) == 1;
            s.Ips = Clean(k.GetValue("IPAddress"));
            s.Masks = Clean(k.GetValue("SubnetMask"));
            s.Gateways = Clean(k.GetValue("DefaultGateway"));
            s.Dns = Convert.ToString(k.GetValue("NameServer", "")).Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            return s;
        }
    }

    static void Netsh(string args)
    {
        ProcessStartInfo i = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"), args);
        i.UseShellExecute = false;
        i.CreateNoWindow = true;
        i.RedirectStandardOutput = true;
        using (Process p = Process.Start(i))
        {
            string o = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            if (p.ExitCode != 0) throw new Exception("netsh " + args + "\r\n" + o.Trim());
        }
    }

    public static void Apply(NetworkInterface a, NetState s)
    {
        if (!s.Dhcp && (s.Ips.Length == 0 || s.Masks.Length < s.Ips.Length)) throw new Exception("固定IPの設定値がありません。");
        int index = a.GetIPProperties().GetIPv4Properties().Index;
        foreach (string c in Commands(index, s, Read(a.Id).Dhcp)) Netsh(c);
    }
}

public class ReleaseInfo
{
    public Version Version;
    public string Url, Sha256;
}

// GitHub のリリースを確認し、インストーラーを取得する
public static class Updater
{
    const string Api = "https://api.github.com/repos/hidetako/IPSwitcher/releases/latest";
    const string Prefix = "https://github.com/hidetako/IPSwitcher/releases/download/";
    // Program Files 内(管理者だけが書き込める場所)に保存し、実行前のすり替えを防ぐ
    static readonly string Folder = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "update");

    public static Version Current
    {
        get
        {
            Version v = Assembly.GetExecutingAssembly().GetName().Version;
            return new Version(v.Major, v.Minor, v.Build);
        }
    }

    public static ReleaseInfo Parse(string json)
    {
        Dictionary<string, object> d = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(json);
        ReleaseInfo r = new ReleaseInfo { Version = new Version(((string)d["tag_name"]).TrimStart('v')) };
        string name = "IPSwitcher-Setup-" + r.Version + ".exe";
        foreach (Dictionary<string, object> a in ((object[])d["assets"]).Cast<Dictionary<string, object>>())
        {
            if ((string)a["name"] != name) continue;
            object digest;
            a.TryGetValue("digest", out digest);
            r.Url = (string)a["browser_download_url"];
            r.Sha256 = (digest as string ?? "").Replace("sha256:", "");
        }
        if (r.Url == null || !r.Url.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)) throw new Exception("リリースにインストーラーが見つかりません。");
        if (!Regex.IsMatch(r.Sha256, "^[0-9a-f]{64}$")) throw new Exception("リリースに検証用の情報がありません。");
        return r;
    }

    static HttpWebResponse Get(string url)
    {
        ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; // TLS 1.2
        HttpWebRequest q = (HttpWebRequest)WebRequest.Create(url);
        q.UserAgent = "IPSwitcher/" + Current;
        q.Timeout = q.ReadWriteTimeout = 15000;
        return (HttpWebResponse)q.GetResponse();
    }

    public static ReleaseInfo Latest()
    {
        using (HttpWebResponse p = Get(Api))
        using (StreamReader r = new StreamReader(p.GetResponseStream(), Encoding.UTF8))
            return Parse(r.ReadToEnd());
    }

    public static string Download(ReleaseInfo r)
    {
        Directory.CreateDirectory(Folder);
        string file = Path.Combine(Folder, "IPSwitcher-Setup.exe");
        using (HttpWebResponse p = Get(r.Url))
        using (Stream i = p.GetResponseStream())
        using (FileStream o = File.Create(file))
            i.CopyTo(o);
        string hash;
        using (SHA256 h = SHA256.Create())
        using (FileStream f = File.OpenRead(file))
            hash = BitConverter.ToString(h.ComputeHash(f)).Replace("-", "").ToLowerInvariant();
        if (hash != r.Sha256)
        {
            File.Delete(file);
            throw new Exception("ダウンロードしたファイルが壊れています。");
        }
        return file;
    }

    public static Process Install(string file)
    {
        return Process.Start(new ProcessStartInfo(file, "/SILENT /NORESTART /relaunch=1") { UseShellExecute = false });
    }

    public static void CleanUp()
    {
        try { if (Directory.Exists(Folder)) Directory.Delete(Folder, true); }
        catch (Exception) { } // 更新直後で使用中なら次回の起動時に消す
    }
}

public class EditForm : Form
{
    readonly TextBox[] box = new TextBox[6];
    readonly CheckBox dhcp = new CheckBox();
    public Profile Result;

    public EditForm(Profile p)
    {
        Text = "設定の登録・編集";
        Font = new Font("Yu Gothic UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(340, 300);
        string[] names = { "名前", "IPアドレス", "サブネット", "ゲートウェイ", "DNS 1", "DNS 2" };
        string[] vals = { p.Name, p.Ip, p.Mask, p.Gateway, p.Dns1, p.Dns2 };
        int y = 14;
        for (int i = 0; i < 6; i++)
        {
            Controls.Add(new Label { Text = names[i], Location = new Point(12, y + 3), Size = new Size(95, 22) });
            box[i] = new TextBox { Text = vals[i], Location = new Point(110, y), Width = 215 };
            Controls.Add(box[i]);
            y += 32;
            if (i == 0)
            {
                dhcp.Text = "自動取得 (DHCP)";
                dhcp.SetBounds(110, y, 215, 24);
                Controls.Add(dhcp);
                y += 30;
            }
        }
        dhcp.CheckedChanged += delegate { for (int i = 1; i <= 3; i++) box[i].Enabled = !dhcp.Checked; };
        dhcp.Checked = p.Dhcp;
        Button ok = new Button { Text = "保存", Location = new Point(145, 256), Size = new Size(85, 30) };
        Button cancel = new Button { Text = "キャンセル", Location = new Point(236, 256), Size = new Size(90, 30), DialogResult = DialogResult.Cancel };
        ok.Click += delegate { Save(); };
        Controls.Add(ok);
        Controls.Add(cancel);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    void Save()
    {
        string[] v = box.Select(b => b.Text.Trim()).ToArray();
        Profile n = new Profile { Name = v[0], Dhcp = dhcp.Checked, Dns1 = v[4], Dns2 = v[5] };
        if (!n.Dhcp) { n.Ip = v[1]; n.Mask = v[2]; n.Gateway = v[3]; }
        string e = Core.Check(n);
        if (e != null) { MessageBox.Show(this, e, Text); return; }
        if (!n.Dhcp) n.Mask = Core.ToMask(n.Mask);
        Result = n;
        DialogResult = DialogResult.OK;
    }
}

public class NameForm : Form
{
    public readonly TextBox Box = new TextBox();

    public NameForm(string name)
    {
        Text = "名前を変更";
        Font = new Font("Yu Gothic UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(320, 94);
        Box.SetBounds(12, 14, 296, 26);
        Box.Text = name;
        Box.SelectAll();
        Button ok = new Button { Text = "保存", Location = new Point(127, 52), Size = new Size(85, 30), DialogResult = DialogResult.OK };
        Button cancel = new Button { Text = "キャンセル", Location = new Point(218, 52), Size = new Size(90, 30), DialogResult = DialogResult.Cancel };
        Box.TextChanged += delegate { ok.Enabled = Box.Text.Trim() != ""; };
        Controls.AddRange(new Control[] { Box, ok, cancel });
        AcceptButton = ok;
        CancelButton = cancel;
    }
}

public class MainForm : Form
{
    const string App = "IP切替";
    readonly string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "profiles.xml");
    Config cfg;
    NetworkInterface[] adapters = new NetworkInterface[0];
    NetworkInterface undoAdapter;
    NetState undoState;
    bool loading;
    int editIndex;

    readonly ComboBox combo = new ComboBox();
    readonly Label current = new Label(), status = new Label();
    readonly FlowLayoutPanel flow = new FlowLayoutPanel();
    readonly Button undo, update;
    readonly System.Windows.Forms.Timer daily = new System.Windows.Forms.Timer();
    bool checking;
    readonly NotifyIcon tray = new NotifyIcon();
    readonly ContextMenuStrip trayMenu = new ContextMenuStrip(), editMenu = new ContextMenuStrip();

    public MainForm()
    {
        cfg = LoadConfig();
        Text = App + "  v" + Updater.Current;
        Font = new Font("Yu Gothic UI", 10);
        ClientSize = new Size(344, 520);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = cfg.TopMost;

        combo.DropDownStyle = ComboBoxStyle.DropDownList;
        combo.SetBounds(10, 10, 254, 28);
        combo.SelectedIndexChanged += delegate
        {
            if (loading) return;
            cfg.AdapterId = adapters[combo.SelectedIndex].Id;
            SaveConfig();
            ShowCurrent();
        };
        current.SetBounds(10, 44, 324, 84);
        current.BorderStyle = BorderStyle.FixedSingle;
        current.BackColor = Color.White;
        current.AutoEllipsis = true;
        flow.SetBounds(10, 136, 330, 256);
        flow.FlowDirection = FlowDirection.TopDown;
        flow.WrapContents = false;
        flow.AutoScroll = true;
        status.SetBounds(10, 396, 324, 42);
        status.Text = "ボタンを右クリックすると、名前の変更・編集・削除ができます。";
        Controls.AddRange(new Control[] { combo, current, flow, status });

        MakeButton("再読込", 270, 9, 64, 28, RefreshAdapters);
        MakeButton("追加", 10, 442, 80, 32, delegate { AddProfile(new Profile { Mask = "255.255.255.0" }); });
        MakeButton("今の設定を登録", 96, 442, 136, 32, Capture_);
        undo = MakeButton("元に戻す", 238, 442, 96, 32, delegate { Switch(undoAdapter, undoState, "直前の設定"); });
        CheckBox top = new CheckBox { Text = "常に手前に表示", Checked = cfg.TopMost };
        top.SetBounds(12, 484, 200, 26);
        top.CheckedChanged += delegate { TopMost = cfg.TopMost = top.Checked; SaveConfig(); };
        Controls.Add(top);
        update = MakeButton("更新を確認", 218, 480, 116, 32, delegate { CheckUpdate(true); });
        daily.Interval = 24 * 60 * 60 * 1000;
        daily.Tick += delegate { if (cfg.AutoUpdate) CheckUpdate(false); };
        daily.Start();
        Shown += delegate
        {
            Updater.CleanUp();
            if (cfg.AutoUpdate) CheckUpdate(false);
        };

        editMenu.Opening += delegate { editIndex = (int)editMenu.SourceControl.Tag; };
        editMenu.Items.Add("名前を変更").Click += delegate { Rename(editIndex); };
        editMenu.Items.Add("編集").Click += delegate
        {
            Profile n = Edit(cfg.Profiles[editIndex]);
            if (n != null) { cfg.Profiles[editIndex] = n; SaveConfig(); ShowProfiles(); }
        };
        editMenu.Items.Add("削除").Click += delegate
        {
            if (MessageBox.Show(this, "「" + cfg.Profiles[editIndex].Name + "」を削除しますか。", App, MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            cfg.Profiles.RemoveAt(editIndex);
            SaveConfig();
            ShowProfiles();
        };

        Icon = SystemIcons.Application;
        tray.Icon = Icon;
        tray.Text = App;
        tray.ContextMenuStrip = trayMenu;
        tray.DoubleClick += delegate { Open(); };
        tray.Visible = true;
        Resize += delegate { if (WindowState == FormWindowState.Minimized) Hide(); };
        FormClosed += delegate { tray.Visible = false; tray.Dispose(); };

        ShowProfiles();
        RefreshAdapters();
    }

    Button MakeButton(string text, int x, int y, int w, int h, Action act)
    {
        Button b = new Button { Text = text };
        b.SetBounds(x, y, w, h);
        b.Click += delegate { act(); };
        Controls.Add(b);
        return b;
    }

    Config LoadConfig()
    {
        if (File.Exists(path))
            using (StreamReader r = new StreamReader(path, Encoding.UTF8))
                return (Config)new XmlSerializer(typeof(Config)).Deserialize(r);
        Config c = new Config();
        c.Profiles.Add(new Profile { Name = "自動取得", Dhcp = true });
        return c;
    }

    void SaveConfig()
    {
        try
        {
            using (StreamWriter w = new StreamWriter(path, false, Encoding.UTF8))
                new XmlSerializer(typeof(Config)).Serialize(w, cfg);
        }
        catch (Exception e) { MessageBox.Show("設定を保存できません。\r\n" + e.Message, App); }
    }

    void Open()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
        RefreshAdapters();
    }

    Profile Edit(Profile p)
    {
        using (EditForm f = new EditForm(p))
        {
            f.TopMost = TopMost;
            return f.ShowDialog(this) == DialogResult.OK ? f.Result : null;
        }
    }

    void Rename(int i)
    {
        using (NameForm f = new NameForm(cfg.Profiles[i].Name))
        {
            f.TopMost = TopMost;
            if (f.ShowDialog(this) != DialogResult.OK) return;
            cfg.Profiles[i].Name = f.Box.Text.Trim();
        }
        SaveConfig();
        ShowProfiles();
    }

    void AddProfile(Profile p)
    {
        Profile n = Edit(p);
        if (n == null) return;
        cfg.Profiles.Add(n);
        SaveConfig();
        ShowProfiles();
    }

    void Capture_()
    {
        if (combo.SelectedIndex < 0) return;
        try
        {
            NetState s = Core.Read(adapters[combo.SelectedIndex].Id);
            AddProfile(new Profile
            {
                Dhcp = s.Dhcp,
                Ip = s.Ips.FirstOrDefault() ?? "", Mask = s.Masks.FirstOrDefault() ?? "", Gateway = s.Gateways.FirstOrDefault() ?? "",
                Dns1 = s.Dns.FirstOrDefault() ?? "", Dns2 = s.Dns.Skip(1).FirstOrDefault() ?? ""
            });
        }
        catch (Exception e) { MessageBox.Show(e.Message, App); }
    }

    void RefreshAdapters()
    {
        loading = true;
        adapters = NetworkInterface.GetAllNetworkInterfaces()
            .Where(a => a.NetworkInterfaceType != NetworkInterfaceType.Loopback && a.NetworkInterfaceType != NetworkInterfaceType.Tunnel && a.Supports(NetworkInterfaceComponent.IPv4))
            .OrderBy(a => a.OperationalStatus != OperationalStatus.Up).ThenBy(a => a.Name).ToArray();
        combo.Items.Clear();
        foreach (NetworkInterface a in adapters)
            combo.Items.Add(a.Name + (a.OperationalStatus == OperationalStatus.Up ? "  [接続中]" : "  [未接続]"));
        if (adapters.Length > 0) combo.SelectedIndex = Math.Max(0, Array.FindIndex(adapters, a => a.Id == cfg.AdapterId));
        loading = false;
        ShowCurrent();
    }

    static string Join(IEnumerable<string> v)
    {
        string s = string.Join(", ", v);
        return s == "" ? "なし" : s;
    }

    void ShowCurrent()
    {
        undo.Enabled = undoState != null;
        if (combo.SelectedIndex < 0) { current.Text = "アダプターが見つかりません"; return; }
        try
        {
            NetworkInterface a = adapters[combo.SelectedIndex];
            IPInterfaceProperties p = a.GetIPProperties();
            string ip = Join(p.UnicastAddresses.Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork).Select(u => u.Address + " / " + u.IPv4Mask));
            string gw = Join(p.GatewayAddresses.Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork).Select(g => g.Address.ToString()));
            string dns = Join(p.DnsAddresses.Where(d => d.AddressFamily == AddressFamily.InterNetwork).Select(d => d.ToString()));
            current.Text = "方式: " + (Core.Read(a.Id).Dhcp ? "DHCP" : "固定") + "\r\nIP: " + ip + "\r\nGW: " + gw + "\r\nDNS: " + dns;
        }
        catch (Exception e) { current.Text = "現在の設定を取得できません: " + e.Message; }
    }

    void ShowProfiles()
    {
        foreach (Control c in flow.Controls.Cast<Control>().ToArray()) { flow.Controls.Remove(c); c.Dispose(); }
        trayMenu.Items.Clear();
        for (int i = 0; i < cfg.Profiles.Count; i++)
        {
            Profile p = cfg.Profiles[i];
            string sub = p.Dhcp ? "DHCP" : p.Ip;
            Button b = new Button { Text = p.Name.Replace("&", "&&") + "\r\n" + sub, Size = new Size(300, 56), Tag = i, ContextMenuStrip = editMenu };
            b.Click += delegate { Use(p); };
            flow.Controls.Add(b);
            trayMenu.Items.Add(p.Name.Replace("&", "&&") + "  (" + sub + ")").Click += delegate
            {
                Use(p);
                tray.ShowBalloonTip(3000, App, status.Text, ToolTipIcon.Info);
            };
        }
        trayMenu.Items.Add(new ToolStripSeparator());
        trayMenu.Items.Add("ウィンドウを開く").Click += delegate { Open(); };
        ToolStripMenuItem auto = new ToolStripMenuItem("自動で更新を確認") { Checked = cfg.AutoUpdate };
        auto.Click += delegate { auto.Checked = cfg.AutoUpdate = !cfg.AutoUpdate; SaveConfig(); };
        trayMenu.Items.Add(auto);
        trayMenu.Items.Add("終了").Click += delegate { Close(); };
    }

    // 時間のかかる処理を別スレッドで行い、結果を画面側へ渡す
    void Background(Action work, Action<Exception> done)
    {
        ThreadPool.QueueUserWorkItem(delegate
        {
            Exception error = null;
            try { work(); }
            catch (Exception e) { error = e; }
            try { BeginInvoke((Action)delegate { done(error); }); }
            catch (InvalidOperationException) { } // 確認中にアプリが終了した
        });
    }

    // manual = false のときは、つながらなくても何も表示しない
    void CheckUpdate(bool manual)
    {
        if (checking) return;
        checking = true;
        update.Enabled = false;
        ReleaseInfo r = null;
        Background(delegate { r = Updater.Latest(); }, delegate(Exception e)
        {
            checking = false;
            update.Enabled = true;
            if (e != null)
            {
                if (manual) MessageBox.Show(this, "更新を確認できませんでした。インターネットへの接続を確認してください。\r\n" + e.Message, App);
                return;
            }
            if (r.Version <= Updater.Current)
            {
                if (manual) MessageBox.Show(this, "最新版です (v" + Updater.Current + ")。", App);
                return;
            }
            update.Text = "更新あり";
            if (!Visible)
            {
                tray.ShowBalloonTip(5000, App, "新しい版 v" + r.Version + " があります。", ToolTipIcon.Info);
                return;
            }
            if (MessageBox.Show(this, "新しい版 v" + r.Version + " があります(現在 v" + Updater.Current + ")。\r\n今すぐ更新しますか。登録した設定は残ります。", App, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes) InstallUpdate(r);
        });
    }

    void InstallUpdate(ReleaseInfo r)
    {
        checking = true;
        update.Enabled = false;
        Say("新しい版をダウンロードしています...", Color.DimGray);
        string file = null;
        Background(delegate { file = Updater.Download(r); }, delegate(Exception e)
        {
            try
            {
                if (e != null) throw e;
                Updater.Install(file).Dispose();
                Close();
            }
            catch (Exception x)
            {
                checking = false;
                update.Enabled = true;
                Say("更新できませんでした。", Color.Firebrick);
                MessageBox.Show(this, "更新できませんでした。今の版はそのまま使えます。\r\n" + x.Message, App, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        });
    }

    void Use(Profile p)
    {
        if (combo.SelectedIndex < 0) { MessageBox.Show("アダプターを選んでください。", App); return; }
        string e = Core.Check(p);
        if (e != null) { MessageBox.Show("「" + p.Name + "」: " + e, App); return; }
        Switch(adapters[combo.SelectedIndex], Core.ToState(p), p.Name);
    }

    void Say(string text, Color c) { status.ForeColor = c; status.Text = text; Refresh(); }

    void Switch(NetworkInterface a, NetState s, string label)
    {
        Cursor = Cursors.WaitCursor;
        Say("切り替え中: " + label, Color.DimGray);
        NetState before = null;
        try
        {
            before = Core.Read(a.Id);
            Core.Apply(a, s);
            undoAdapter = a;
            undoState = before;
            WaitResult(a.Id, s, label);
        }
        catch (Exception e)
        {
            string m = "切り替えに失敗しました。\r\n\r\n" + e.Message;
            if (before != null)
            {
                try { Core.Apply(a, before); m += "\r\n\r\n元の設定に戻しました。"; }
                catch (Exception) { m += "\r\n\r\n元の設定にも戻せませんでした。Windowsのネットワーク設定を確認してください。"; }
            }
            Say("切り替えに失敗しました。", Color.Firebrick);
            MessageBox.Show(m, App, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally { Cursor = Cursors.Default; ShowCurrent(); }
    }

    // 最大6秒、アドレスが確定するのを待つ
    void WaitResult(string id, NetState s, string label)
    {
        for (int t = 0; t < 12; t++)
        {
            Thread.Sleep(500);
            NetworkInterface n = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(x => x.Id == id);
            if (n == null || n.OperationalStatus != OperationalStatus.Up)
            {
                if (t < 4) continue; // 切り替え直後の一時的な切断を待つ
                Say("設定しましたが、アダプターは未接続です。", Color.Firebrick);
                return;
            }
            foreach (UnicastIPAddressInformation u in n.GetIPProperties().UnicastAddresses)
            {
                if (u.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                if (s.Dhcp ? u.PrefixOrigin != PrefixOrigin.Dhcp : u.Address.ToString() != s.Ips[0]) continue;
                if (u.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Duplicate)
                {
                    Say("このIPは他の機器が使用中です。「元に戻す」を押してください。", Color.Firebrick);
                    return;
                }
                if (u.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)
                {
                    Say("切り替えました: " + label, Color.DarkGreen);
                    return;
                }
            }
        }
        Say("設定しましたが、IPの確定を確認できていません。", Color.Firebrick);
    }
}

public static class Program
{
    [STAThread]
    public static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        MainForm f;
        try { f = new MainForm(); }
        catch (Exception e)
        {
            MessageBox.Show("起動できません。profiles.xml が壊れている場合は、別名に変えてから起動してください。\r\n" + e.Message, "IP切替");
            return;
        }
        Application.Run(f);
    }
}
