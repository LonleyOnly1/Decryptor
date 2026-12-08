using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

// ============================================================================
//  pCrypt Decryptor  -  By : .k.iv. | Ezio
//  Algorithm: MTA teaDecode (XTEA, 32 rounds) + key = first 16 bytes.
//  Output: decrypted\... (original .dff/.txd/.col files)
// ============================================================================

class Program
{
    const uint DELTA = 0x9E3779B9u;
    const uint SUM0  = 0xC6EF3720u;
    const string OUT_DIR = "decrypted";

    static readonly string[] ORACLE_FILES = {
        "MTA Server.exe",
        "core.dll",
        "net.dll",
        "pthread.dll",
        "xmll.dll",
        Path.Combine("mods", "deathmatch", "deathmatch.dll"),
        Path.Combine("mods", "deathmatch", "lua5.1.dll"),
        Path.Combine("mods", "deathmatch", "pcre3.dll"),
        Path.Combine("mods", "deathmatch", "acl.xml")
    };

    const string META_XML =
        "<meta>\n" +
        "    <info author=\"pcrypt\" name=\"zzkey\" type=\"script\" version=\"1.0\"/>\n" +
        "    <script src=\"probe.lua\" type=\"server\"/>\n" +
        "    <script src=\"key.pcrypt\" type=\"server\"/>\n" +
        "</meta>\n";

    const string PROBE_LUA =
        "local files = {__FILES__}\n" +
        "local parts = {}\n" +
        "local function log(s)\n" +
        "    parts[#parts + 1] = tostring(s)\n" +
        "    local f = fileCreate(\"run_log.txt\")\n" +
        "    if f then fileWrite(f, table.concat(parts, \"\\n\")); fileClose(f) end\n" +
        "end\n" +
        "log(\"start\")\n" +
        "local origDecode = decodeString\n" +
        "decodeString = function(alg, data, opts, cb)\n" +
        "    if type(opts) == \"table\" and type(opts.key) == \"string\" then\n" +
        "        log(\"KEY:\" .. opts.key)\n" +
        "    end\n" +
        "    return origDecode(alg, data, opts, cb)\n" +
        "end\n" +
        "local idx = 0\n" +
        "local function step()\n" +
        "    idx = idx + 1\n" +
        "    local n = files[idx]\n" +
        "    if not n then log(\"DONE\"); return end\n" +
        "    local ok, err = pcall(function()\n" +
        "        pDecrypt(n .. \".pcrypt\", function(data)\n" +
        "            if type(data) == \"string\" then log(\"OK:\" .. n) else log(\"ERR:\" .. n .. \":nil\") end\n" +
        "            step()\n" +
        "        end)\n" +
        "    end)\n" +
        "    if not ok then log(\"ERR:\" .. n .. \":\" .. tostring(err)); step() end\n" +
        "end\n" +
        "addEventHandler(\"onResourceStart\", resourceRoot, function()\n" +
        "    setTimer(function()\n" +
        "        if type(pDecrypt) ~= \"function\" then log(\"NOPDECRYPT\"); return end\n" +
        "        step()\n" +
        "    end, 200, 1)\n" +
        "end)\n";

    const string CONF_TMPL =
        "<config>\n" +
        "    <servername>pcrypt</servername>\n" +
        "    <serverip>127.0.0.1</serverip>\n" +
        "    <serverport>{0}</serverport>\n" +
        "    <maxplayers>1</maxplayers>\n" +
        "    <httpport>{1}</httpport>\n" +
        "    <ase>0</ase>\n" +
        "    <resource src=\"zzkey\" startup=\"1\" protected=\"0\" />\n" +
        "</config>\n";

    static readonly string[] KEY_FILE_NAMES = {
        "key.txt", "KEY.txt", "Key.txt", "key", "KEY", "Key",
        "key.key", "chave.txt", "pcrypt.txt"
    };

    static string exeDir;
    static string outDir;
    static int okCount = 0, failCount = 0, skipCount = 0;
    static long totalBytes = 0;

    // ------------------------------------------------------------------ main --
    static int Main(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch { }

        exeDir = AppDomain.CurrentDomain.BaseDirectory;
        exeDir = exeDir.TrimEnd('\\');

        string target = null;
        string keyArg = null;
        bool ask = false;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (a == "--key" || a == "-k")
            {
                if (i + 1 < args.Length) keyArg = args[++i];
            }
            else if (a == "--ask") ask = true;
            else if (a == "--out" || a == "-o")
            {
                if (i + 1 < args.Length) outDir = args[++i];
            }
            else if (!a.StartsWith("-") && target == null)
            {
                target = a;
            }
        }

        if (target == null) target = exeDir;
        target = Path.GetFullPath(target);

        if (outDir == null) outDir = Path.Combine(exeDir, OUT_DIR);
        outDir = Path.GetFullPath(outDir);

        Banner();

        // الأداة بتشتغل جوه فولدرها بس
        if (!IsInsideOrEqual(target, exeDir))
        {
            Console.WriteLine("  [!] الأداة بتفك الملفات اللي جوه فولدرها بس.");
            Console.WriteLine("      هستخدم فولدر الأداة: " + exeDir);
            target = exeDir;
        }

        if (!IsInsideOrEqual(outDir, exeDir))
        {
            Console.WriteLine("  [!] مجلد الناتج لازم يكون جوه فولدر الأداة — هستخدم decrypted.");
            outDir = Path.Combine(exeDir, OUT_DIR);
        }

        Console.WriteLine("  الفولدر: " + target);
        Console.WriteLine();

        if (!Directory.Exists(target) && !File.Exists(target))
        {
            Error("المسار مش موجود: " + target);
            return 1;
        }

        List<string> files = FindPcrypt(target);
        if (files.Count == 0)
        {
            Console.WriteLine("  [!] مفيش ملفات .pcrypt في الفولدر ده.");
            Console.WriteLine("      حط ملفات الماب (dff.pcrypt / txd.pcrypt / col.pcrypt) جانب الأداة أو في فولدر جواها.");
            return 2;
        }

        Console.WriteLine("  عدد الملفات: " + files.Count);
        Console.WriteLine();

        // smallest file is the fastest key check
        files.Sort(delegate(string x, string y)
        {
            long sx = SafeSize(x), sy = SafeSize(y);
            return sx.CompareTo(sy);
        });
        string probe = files[0];
        string probeExt = ExtOf(probe);

        // ---------------------------------------------------------- key ----
        byte[] key = null;
        string keySource = null;
        byte[] probeData = SafeRead(probe);
        string autoKey = null;
        string autoSource = null;

        // 1) المفتاح اللي المستخدم كتبه
        if (keyArg != null && keyArg.Trim().Length > 0)
        {
            byte[] k = Encoding.UTF8.GetBytes(keyArg.Trim());
            if (CheckKey(k, probeData, probeExt))
            {
                key = k;
                keySource = "المفتاح اللي كتبته";
            }
            else
            {
                Console.WriteLine("  [!] المفتاح اللي كتبته غلط — هدوّر تلقائياً.");
            }
        }

        // 2) key.pcrypt تلقائياً، وبعده فحص كل ملفات فولدر الأداة
        if (key == null)
        {
            string keyPcrypt = FindKeyPcrypt(exeDir);
            if (keyPcrypt != null)
            {
                Console.WriteLine("  [i] لقيت key.pcrypt — بجرب أستخرج المفتاح تلقائياً...");
                autoKey = TryOracleKey(keyPcrypt, probe, probeExt, probeData);
                if (autoKey != null)
                {
                    autoSource = "مستخرج تلقائياً من key.pcrypt";
                }
                else
                {
                    Console.WriteLine("  [!] مقدرتش أستخرج المفتاح من key.pcrypt — هدوّر في ملفات الأداة.");
                }
            }

            if (autoKey == null)
            {
                Console.WriteLine("  [i] بفحص ملفات فولدر الأداة على مفتاح...");
                autoKey = ScanAllFilesForKey(probeData, probeExt);
                if (autoKey != null) autoSource = "مفتاح موجود في ملفات الأداة";
            }
        }

        bool interactive = !Console.IsInputRedirected;

        if (key == null && autoKey != null && !ask)
        {
            key = Encoding.UTF8.GetBytes(autoKey);
            keySource = autoSource;
        }

        if (key == null && interactive)
        {
            key = PromptKey(probeData, probeExt, autoKey, out keySource);
        }

        if (key == null && autoKey != null)
        {
            key = Encoding.UTF8.GetBytes(autoKey);
            keySource = autoSource;
        }

        if (key == null || key.Length == 0)
        {
            Console.WriteLine();
            Error("مفيش مفتاح. حط key.pcrypt جانب الأداة، أو اكتب المفتاح في key.txt، أو اكتبه وقت التشغيل.");
            NoteKeyPcrypt(target);
            return 3;
        }

        // ------------------------------------------------------- decrypt ----
        Console.WriteLine();
        Console.WriteLine("  المفتاح: " + keySource);
        Console.WriteLine("  ------------------------------------------------------------");

        Stopwatch total = Stopwatch.StartNew();
        int index = 0;
        foreach (string file in files)
        {
            index++;
            string rel = RelPath(exeDir, file);
            string name = Path.GetFileName(file);
            string ext = ExtOf(file);
            long size = SafeSize(file);

            Console.Write(string.Format("  [{0}/{1}] {2,-34} {3,9}  ...  ",
                index, files.Count, Shorten(name, 34), SizeText(size)));
            Console.Out.Flush();

            try
            {
                byte[] data = File.ReadAllBytes(file);
                if (data.Length < 8 || (data.Length % 4) != 0)
                {
                    Console.WriteLine("تخطي (حجم غير صالح)");
                    skipCount++;
                    continue;
                }

                Stopwatch sw = Stopwatch.StartNew();
                byte[] plain = TeaDecode(data, key);
                plain = TrimPadding(plain, ext);
                sw.Stop();

                if (!Verify(plain, ext))
                {
                    Console.WriteLine("فشل (المفتاح غلط أو الملف تالف)");
                    failCount++;
                    continue;
                }

                string outRel = rel.Substring(0, rel.Length - ".pcrypt".Length);
                string outPath = Path.Combine(outDir, outRel);
                Directory.CreateDirectory(Path.GetDirectoryName(outPath));
                File.WriteAllBytes(outPath, plain);

                Console.WriteLine(string.Format("تم  ({0})  {1:0.0}s", SizeText(plain.Length), sw.Elapsed.TotalSeconds));
                okCount++;
                totalBytes += plain.Length;
            }
            catch (Exception e)
            {
                Console.WriteLine("فشل: " + e.Message);
                failCount++;
            }
        }

        total.Stop();

        Console.WriteLine("  ------------------------------------------------------------");
        Console.WriteLine(string.Format("  تم: {0}   فشل: {1}   تخطي: {2}   الحجم: {3}   الوقت: {4:0.0}s",
            okCount, failCount, skipCount, SizeText(totalBytes), total.Elapsed.TotalSeconds));
        if (okCount > 0)
        {
            Console.WriteLine();
            Console.WriteLine("  الملفات المفكوكة في: " + outDir);
        }
        Console.WriteLine();

        if (failCount > 0 && okCount == 0)
        {
            Console.WriteLine("  [!] كل الملفات فشلت. غالباً المفتاح مش بتاع الماب ده.");
            return 4;
        }
        return okCount > 0 ? 0 : 1;
    }

    // ------------------------------------------------------------------ UI ---
    static void Banner()
    {
        Console.WriteLine("================================================================");
        Console.WriteLine("  pCrypt Decryptor  -  By : .k.iv. | Ezio / Kiven |");
        Console.WriteLine("================================================================");
    }

    static void Error(string msg)
    {
        Console.WriteLine("  [!] " + msg);
    }

    static void NoteKeyPcrypt(string target)
    {
        if (FindKeyPcrypt(exeDir) != null)
        {
            Console.WriteLine();
            Console.WriteLine("  ملاحظة: لقيت key.pcrypt، بس الاستخراج التلقائي محتاج MTA Server يكون متسطّب.");
            Console.WriteLine("          لو المفتاح عندك نصاً، حطه في key.txt أو اكتبه وقت التشغيل.");
        }
    }

    // --------------------------------------------------------------- key ------
    static byte[] PromptKey(byte[] probeData, string probeExt, string autoKey, out string source)
    {
        source = null;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (autoKey != null)
                Console.Write("  اكتب مفتاح الماب (Enter = المفتاح اللي لقيته): ");
            else
                Console.Write("  اكتب مفتاح الماب: ");

            string input = Console.ReadLine();
            if (input != null) input = input.Trim();

            if (input != null && input.Length > 0)
            {
                byte[] k = Encoding.UTF8.GetBytes(input);
                if (CheckKey(k, probeData, probeExt))
                {
                    source = "المفتاح اللي كتبته";
                    return k;
                }
                Console.WriteLine("  [!] المفتاح غلط — جرّب تاني.");
                continue;
            }

            if (autoKey != null)
            {
                byte[] k = Encoding.UTF8.GetBytes(autoKey);
                if (CheckKey(k, probeData, probeExt))
                {
                    source = "المفتاح اللي لقيته تلقائياً";
                    return k;
                }
            }

            Console.WriteLine("  [!] مفيش مفتاح صالح. حط key.pcrypt أو key.txt جانب الأداة.");
            break;
        }
        return null;
    }

    static string FindKeyPcrypt(string root)
    {
        try
        {
            string direct = Path.Combine(root, "key.pcrypt");
            if (File.Exists(direct)) return direct;

            List<string> found = new List<string>();
            CollectKeyPcrypt(root, found, 0);
            if (found.Count == 0) return null;

            found.Sort(delegate(string a, string b)
            {
                int da = DirDepth(root, a);
                int db = DirDepth(root, b);
                if (da != db) return da.CompareTo(db);
                return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
            });
            return found[0];
        }
        catch { return null; }
    }

    static void CollectKeyPcrypt(string dir, List<string> found, int depth)
    {
        if (depth > 4 || found.Count >= 20) return;
        try
        {
            foreach (string f in Directory.GetFiles(dir, "*.pcrypt"))
            {
                if (string.Equals(Path.GetFileName(f), "key.pcrypt", StringComparison.OrdinalIgnoreCase))
                    found.Add(f);
            }
            foreach (string d in Directory.GetDirectories(dir))
            {
                string nm = Path.GetFileName(d);
                if (string.Equals(nm, OUT_DIR, StringComparison.OrdinalIgnoreCase)) continue;
                CollectKeyPcrypt(d, found, depth + 1);
            }
        }
        catch { }
    }

    static int DirDepth(string root, string file)
    {
        try
        {
            string r = Path.GetFullPath(root).TrimEnd('\\');
            string f = Path.GetFullPath(Path.GetDirectoryName(file)).TrimEnd('\\');
            if (f.Length <= r.Length) return 0;
            return f.Substring(r.Length).Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries).Length;
        }
        catch { return 99; }
    }

    // فحص كل ملفات فولدر الأداة على نص مفتاح صالح
    static string ScanAllFilesForKey(byte[] probeData, string probeExt)
    {
        List<string> files = new List<string>();
        CollectFiles(exeDir, files, 0);

        files.Sort(delegate(string a, string b)
        {
            int ka = IsKeyName(a) ? 0 : 1;
            int kb = IsKeyName(b) ? 0 : 1;
            if (ka != kb) return ka.CompareTo(kb);
            long sa = SafeSize(a);
            long sb = SafeSize(b);
            int c = sa.CompareTo(sb);
            if (c != 0) return c;
            return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
        });

        List<KeyCand> cands = new List<KeyCand>();
        HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (string f in files)
        {
            if (f.EndsWith(".pcrypt", StringComparison.OrdinalIgnoreCase)) continue;
            long sz = SafeSize(f);
            if (sz <= 0 || sz > 1024 * 1024) continue;
            CollectCandidates(f, cands, seen);
        }

        cands.Sort(delegate(KeyCand a, KeyCand b)
        {
            if (a.Score != b.Score) return a.Score.CompareTo(b.Score);
            if (a.Value.Length != b.Value.Length) return b.Value.Length.CompareTo(a.Value.Length);
            return string.Compare(a.Value, b.Value, StringComparison.Ordinal);
        });

        foreach (KeyCand c in cands)
        {
            if (CheckKey(Encoding.UTF8.GetBytes(c.Value), probeData, probeExt))
                return c.Value;
        }
        return null;
    }

    static void CollectFiles(string dir, List<string> list, int depth)
    {
        if (depth > 5) return;
        try
        {
            foreach (string f in Directory.GetFiles(dir))
            {
                if (IsInside(f, outDir)) continue;
                if (depth > 0 && !IsTextLike(f) && !IsKeyName(f)) continue;
                list.Add(f);
            }
            foreach (string d in Directory.GetDirectories(dir))
            {
                string nm = Path.GetFileName(d);
                if (string.Equals(nm, OUT_DIR, StringComparison.OrdinalIgnoreCase)) continue;
                if (IsInside(d, outDir)) continue;
                CollectFiles(d, list, depth + 1);
            }
        }
        catch { }
    }

    static bool IsTextLike(string file)
    {
        string e = Path.GetExtension(file).ToLowerInvariant();
        return e == ".txt" || e == ".ini" || e == ".cfg" || e == ".conf" ||
               e == ".json" || e == ".xml" || e == ".lua" || e == ".bat" ||
               e == ".cmd" || e == ".md" || e == ".log" || e == ".key" ||
               e == ".dat" || e == ".cs" || e == ".html" || e == ".htm" ||
               e == ".csv" || e == ".yml" || e == ".yaml" || e == ".php";
    }

    static bool IsKeyName(string path)
    {
        string full = Path.GetFileName(path);
        string n = Path.GetFileNameWithoutExtension(path).ToLowerInvariant();

        foreach (string nm in KEY_FILE_NAMES)
            if (string.Equals(full, nm, StringComparison.OrdinalIgnoreCase)) return true;

        if (n == "key" || n == "keys" || n == "password" || n == "secret" || n == "pcrypt") return true;
        if (n.IndexOf("key") >= 0 || n.IndexOf("مفتاح") >= 0 || n.IndexOf("pass") >= 0) return true;
        return false;
    }

    class KeyCand
    {
        public string Value;
        public int Score;
    }

    static void CollectCandidates(string path, List<KeyCand> list, HashSet<string> seen)
    {
        string text;
        try
        {
            byte[] raw = File.ReadAllBytes(path);
            if (raw.Length == 0) return;

            if (raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
                text = Encoding.Unicode.GetString(raw, 2, raw.Length - 2);
            else if (raw.Length >= 2 && raw[0] == 0xFE && raw[1] == 0xFF)
                text = Encoding.BigEndianUnicode.GetString(raw, 2, raw.Length - 2);
            else
            {
                int nul = 0;
                for (int i = 0; i < raw.Length && i < 512; i++)
                    if (raw[i] == 0) nul++;
                if (nul > 8) return;
                text = Encoding.UTF8.GetString(raw);
            }
            if (text.Length > 0 && text[0] == '\uFEFF') text = text.Substring(1);
        }
        catch { return; }

        int boost = IsKeyName(path) ? 0 : 2;

        foreach (string rawLine in text.Split(new char[] { '\r', '\n' }))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("#") || line.StartsWith("//")) continue;

            string labeled = Regex.Replace(line, @"^\s*(?:key|keys|مفتاح|المفتاح|pcrypt|pCrypt|password)\s*[:=]\s*", "",
                RegexOptions.IgnoreCase);
            labeled = labeled.Trim().Trim('"', '\'', '`', ' ', '\t', ':');
            if (labeled.Length >= 8 && labeled.Length <= 64 && !HasSpace(labeled))
                AddCand(list, labeled, boost, seen);

            foreach (Match m in Regex.Matches(rawLine, @"[A-Za-z0-9_\-\.+/=]{8,64}"))
                AddCand(list, m.Value, boost, seen);
        }
    }

    static void AddCand(List<KeyCand> list, string value, int boost, HashSet<string> seen)
    {
        if (value == null) return;

        string v = value.Trim().Trim('"', '\'', '`', ' ', '\t', '.', ',', ';', ':');
        if (v.Length < 8 || v.Length > 64) return;
        if (HasSpace(v)) return;
        if (v.IndexOf("http", StringComparison.OrdinalIgnoreCase) >= 0) return;
        if (!seen.Add(v)) return;

        int score = boost;

        if (v.Length == 32) { }
        else if (v.Length == 16) score += 1;
        else score += 3;

        if (Regex.IsMatch(v, @"^[A-Za-z0-9_\-]+$")) { }
        else if (Regex.IsMatch(v, @"^[A-Za-z0-9_\-+/=]+$")) score += 1;
        else score += 4;

        KeyCand c = new KeyCand();
        c.Value = v;
        c.Score = score;
        list.Add(c);
    }

    static bool HasSpace(string s)
    {
        return s.IndexOf(' ') >= 0 || s.IndexOf('\t') >= 0;
    }

    static bool CheckKey(byte[] key, byte[] data, string ext)
    {
        try
        {
            if (key == null || key.Length == 0 || data == null) return false;
            if (data.Length < 8 || (data.Length % 4) != 0) return false;
            byte[] pt = TeaDecode(data, key);
            return Verify(pt, ext);
        }
        catch { return false; }
    }

    static byte[] SafeRead(string path)
    {
        try { return File.ReadAllBytes(path); } catch { return null; }
    }

    // --------------------------------------------------------- MTA oracle -----
    static string TryOracleKey(string keyPcrypt, string probe, string probeExt, byte[] probeData)
    {
        string hash = Sha256File(keyPcrypt);

        if (hash != null)
        {
            string cached = CacheGet(hash);
            if (cached != null && CheckKey(Encoding.UTF8.GetBytes(cached), probeData, probeExt))
            {
                Console.WriteLine("  [i] المفتاح كان محفوظ من مرة قبل كده — استخدمته على طول.");
                return cached;
            }
        }

        string mtaDir = FindMtaServer();
        if (mtaDir == null)
        {
            Console.WriteLine("  [!] مش لاقي MTA Server على الجهاز.");
            Console.WriteLine("      لو عندك سيرفر MTA، حط مساره في ملف mta_path.txt جانب الأداة.");
            return null;
        }

        string ws;
        try { ws = EnsureOracleWorkspace(mtaDir); }
        catch (Exception e)
        {
            Console.WriteLine("  [!] تجهيز MTA فشل: " + e.Message);
            return null;
        }

        string dm = Path.Combine(ws, Path.Combine("mods", "deathmatch"));
        string res = Path.Combine(dm, Path.Combine("resources", "zzkey"));
        string logPath = Path.Combine(res, "run_log.txt");
        Process proc = null;
        string logText = "";

        try
        {
            if (Directory.Exists(res)) Directory.Delete(res, true);
            Directory.CreateDirectory(Path.Combine(res, "pcrypted"));

            string baseName = "probe" + (probeExt.Length > 0 ? "." + probeExt : "");
            string luaName = baseName.Replace("\\", "\\\\").Replace("\"", "\\\"");
            File.Copy(probe, Path.Combine(Path.Combine(res, "pcrypted"), baseName + ".pcrypt"), true);
            File.Copy(keyPcrypt, Path.Combine(res, "key.pcrypt"), true);

            File.WriteAllText(Path.Combine(res, "meta.xml"), META_XML, new UTF8Encoding(false));
            File.WriteAllText(Path.Combine(res, "probe.lua"),
                PROBE_LUA.Replace("__FILES__", "\"" + luaName + "\""), new UTF8Encoding(false));

            int port = FreeUdpPort();
            int http = FreeTcpPort();
            File.WriteAllText(Path.Combine(dm, "mtaserver.conf"),
                string.Format(CONF_TMPL, port, http), new UTF8Encoding(false));

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = Path.Combine(ws, "MTA Server.exe");
            psi.Arguments = "-s --ip 127.0.0.1 --port " + port + " --httpport " + http;
            psi.WorkingDirectory = ws;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            proc = Process.Start(psi);

            Stopwatch sw = Stopwatch.StartNew();
            while (sw.Elapsed.TotalSeconds < 25)
            {
                Thread.Sleep(150);

                if (File.Exists(logPath))
                {
                    string t = ReadTextShared(logPath);
                    if (t != null) logText = t;
                    if (logText.IndexOf("KEY:", StringComparison.Ordinal) >= 0 ||
                        logText.IndexOf("DONE", StringComparison.Ordinal) >= 0 ||
                        logText.IndexOf("NOPDECRYPT", StringComparison.Ordinal) >= 0) break;
                }

                try { if (proc.HasExited) break; } catch { break; }
            }
        }
        catch (Exception e)
        {
            Console.WriteLine("  [!] تشغيل MTA فشل: " + e.Message);
        }
        finally
        {
            KillTree(proc);
            try { Thread.Sleep(250); } catch { }
            try { if (Directory.Exists(res)) Directory.Delete(res, true); } catch { }
        }

        string found = null;
        foreach (string line in logText.Split(new char[] { '\r', '\n' }))
        {
            string l = line.Trim();
            if (l.StartsWith("KEY:", StringComparison.Ordinal))
            {
                found = l.Substring(4).Trim();
                break;
            }
        }

        if (found == null || found.Length == 0)
        {
            if (logText.IndexOf("NOPDECRYPT", StringComparison.Ordinal) >= 0)
                Console.WriteLine("  [!] key.pcrypt مش بيوفّر دالة pDecrypt — الملف ممكن يكون تالف أو مش بتاع pCrypt.");
            else if (logText.Length == 0)
                Console.WriteLine("  [!] MTA Server ماشتغلش أو مفيش رد.");
            return null;
        }

        if (!CheckKey(Encoding.UTF8.GetBytes(found), probeData, probeExt))
        {
            Console.WriteLine("  [!] المفتاح اللي MTA استخرجه مش بيفك الملف — ممكن key.pcrypt مش بتاع نفس الماب.");
            return null;
        }

        if (hash != null) CachePut(hash, found);
        return found;
    }

    static string FindMtaServer()
    {
        List<string> cands = new List<string>();

        AddEnvCandidate(cands, "MTA_SERVER");
        AddEnvCandidate(cands, "MTA_SERVER_PATH");

        try
        {
            string local = Path.Combine(exeDir, "mta_path.txt");
            if (File.Exists(local))
            {
                string s = File.ReadAllText(local).Trim().Trim('"');
                if (s.Length > 0 && !s.StartsWith("#")) cands.Add(s);
            }
        }
        catch { }

        try
        {
            string marker = Path.Combine(OracleRoot(), "_source.txt");
            if (File.Exists(marker))
            {
                string s = File.ReadAllText(marker).Trim();
                if (s.Length > 0) cands.Add(s);
            }
        }
        catch { }

        RegistryCandidates(cands);

        string pf = Environment.GetEnvironmentVariable("ProgramFiles");
        string pf86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)");
        string lad = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string cad = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string[] roots = { pf, pf86, lad, cad, @"C:\Games", @"D:\Games", @"E:\Games" };
        string[] names = {
            "MTA San Andreas 1.6", "MTA San Andreas 1.5",
            "Multi Theft Auto San Andreas All", "MTA San Andreas", "mta sa"
        };

        foreach (string root in roots)
        {
            if (string.IsNullOrEmpty(root)) continue;
            foreach (string nm in names)
            {
                cands.Add(Path.Combine(root, Path.Combine(nm, "server")));
                cands.Add(Path.Combine(root, nm));
            }
        }

        foreach (string c in cands)
        {
            string dir = CleanCandidate(c);
            if (dir == null) continue;
            if (ValidServerDir(dir)) return Path.GetFullPath(dir);
            string sub = Path.Combine(dir, "server");
            if (ValidServerDir(sub)) return Path.GetFullPath(sub);
        }

        // بحث سريع محدود (3 ثواني) لو كل المسارات فشلت
        DateTime deadline = DateTime.UtcNow.AddSeconds(3);
        string[] drives = { "C:\\", "D:\\", "E:\\", "F:\\" };
        foreach (string drive in drives)
        {
            if (!Directory.Exists(drive)) continue;
            string hit = ScanForServer(drive, deadline);
            if (hit != null) return hit;
        }
        return null;
    }

    static void AddEnvCandidate(List<string> cands, string name)
    {
        try
        {
            string v = Environment.GetEnvironmentVariable(name);
            if (!string.IsNullOrEmpty(v)) cands.Add(v);
        }
        catch { }
    }

    static string CleanCandidate(string c)
    {
        try
        {
            if (string.IsNullOrEmpty(c)) return null;
            string s = Environment.ExpandEnvironmentVariables(c).Trim().Trim('"').Trim();
            if (s.Length == 0) return null;

            string[] cut = { "\\uninstall.exe", "/uninstall.exe", "\\Uninstall.exe" };
            foreach (string m in cut)
                if (s.EndsWith(m, StringComparison.OrdinalIgnoreCase))
                    s = s.Substring(0, s.Length - m.Length);

            if (File.Exists(s)) return Path.GetDirectoryName(s);
            return s;
        }
        catch { return null; }
    }

    static bool ValidServerDir(string dir)
    {
        try { return !string.IsNullOrEmpty(dir) && File.Exists(Path.Combine(dir, "MTA Server.exe")); }
        catch { return false; }
    }

    static void RegistryCandidates(List<string> cands)
    {
        RegistryKey[] roots = { Registry.LocalMachine, Registry.CurrentUser };
        string[] paths = {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        };

        foreach (RegistryKey root in roots)
        {
            foreach (string p in paths)
            {
                try
                {
                    using (RegistryKey key = root.OpenSubKey(p))
                    {
                        if (key == null) continue;
                        foreach (string sub in key.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey sk = key.OpenSubKey(sub))
                                {
                                    if (sk == null) continue;
                                    string name = sk.GetValue("DisplayName") as string;
                                    if (name == null) continue;
                                    if (name.IndexOf("Multi Theft Auto", StringComparison.OrdinalIgnoreCase) < 0 &&
                                        !name.StartsWith("MTA", StringComparison.OrdinalIgnoreCase)) continue;

                                    string[] vals = { "InstallLocation", "UninstallString", "DisplayIcon", "InstallDir" };
                                    foreach (string val in vals)
                                    {
                                        string s = sk.GetValue(val) as string;
                                        if (!string.IsNullOrEmpty(s)) { cands.Add(s); break; }
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
        }
    }

    static string ScanForServer(string root, DateTime deadline)
    {
        Queue<string> dirs = new Queue<string>();
        Queue<int> depths = new Queue<int>();
        dirs.Enqueue(root);
        depths.Enqueue(0);

        while (dirs.Count > 0)
        {
            if (DateTime.UtcNow > deadline) return null;

            string dir = dirs.Dequeue();
            int depth = depths.Dequeue();

            try
            {
                if (File.Exists(Path.Combine(dir, "MTA Server.exe"))) return Path.GetFullPath(dir);
                if (depth >= 4) continue;

                foreach (string d in Directory.GetDirectories(dir))
                {
                    string nm = Path.GetFileName(d).ToLowerInvariant();
                    if (nm == "windows" || nm == "$recycle.bin" || nm == "system volume information" ||
                        nm == "node_modules" || nm == "appdata" || nm == "temp" || nm == "tmp" ||
                        nm.StartsWith(".")) continue;
                    dirs.Enqueue(d);
                    depths.Enqueue(depth + 1);
                }
            }
            catch { }
        }
        return null;
    }

    static string OracleBase()
    {
        string b = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrEmpty(b)) b = Path.GetTempPath();
        return Path.Combine(b, "pcrypt-decrypt");
    }

    static string OracleRoot()
    {
        return Path.Combine(OracleBase(), "oracle");
    }

    static string EnsureOracleWorkspace(string mtaDir)
    {
        string ws = OracleRoot();
        string marker = Path.Combine(ws, "_source.txt");

        string old = null;
        try { if (File.Exists(marker)) old = File.ReadAllText(marker).Trim(); } catch { }

        bool needCopy = old == null ||
            !string.Equals(Path.GetFullPath(old).TrimEnd('\\'), Path.GetFullPath(mtaDir).TrimEnd('\\'),
                StringComparison.OrdinalIgnoreCase);

        if (!needCopy)
        {
            foreach (string rel in ORACLE_FILES)
            {
                if (!File.Exists(Path.Combine(ws, rel))) { needCopy = true; break; }
            }
        }

        if (!needCopy) return ws;

        if (string.Equals(Path.GetFullPath(ws).TrimEnd('\\'), Path.GetFullPath(mtaDir).TrimEnd('\\'),
            StringComparison.OrdinalIgnoreCase))
            return ws;

        if (Directory.Exists(ws)) Directory.Delete(ws, true);
        Directory.CreateDirectory(ws);

        foreach (string rel in ORACLE_FILES)
        {
            string src = Path.Combine(mtaDir, rel);
            string dst = Path.Combine(ws, rel);
            string d = Path.GetDirectoryName(dst);
            if (!string.IsNullOrEmpty(d)) Directory.CreateDirectory(d);
            if (!File.Exists(src)) throw new FileNotFoundException("ناقص ملف من سيرفر MTA: " + rel);
            File.Copy(src, dst, true);
        }

        Directory.CreateDirectory(Path.Combine(ws, Path.Combine("mods", Path.Combine("deathmatch", "resources"))));
        File.WriteAllText(marker, mtaDir, new UTF8Encoding(false));
        return ws;
    }

    static string Sha256File(string path)
    {
        try
        {
            using (FileStream fs = File.OpenRead(path))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(64);
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }
        catch { return null; }
    }

    static string CacheGet(string hash)
    {
        try
        {
            string p = Path.Combine(OracleBase(), "key_cache.txt");
            if (!File.Exists(p)) return null;
            foreach (string line in File.ReadAllLines(p))
            {
                int tab = line.IndexOf('\t');
                if (tab <= 0) continue;
                if (string.Equals(line.Substring(0, tab), hash, StringComparison.OrdinalIgnoreCase))
                    return line.Substring(tab + 1);
            }
        }
        catch { }
        return null;
    }

    static void CachePut(string hash, string key)
    {
        try
        {
            string dir = OracleBase();
            Directory.CreateDirectory(dir);
            string p = Path.Combine(dir, "key_cache.txt");

            List<string> lines = new List<string>();
            lines.Add(hash + "\t" + key.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' '));

            if (File.Exists(p))
            {
                foreach (string line in File.ReadAllLines(p))
                {
                    int tab = line.IndexOf('\t');
                    if (tab <= 0) continue;
                    if (string.Equals(line.Substring(0, tab), hash, StringComparison.OrdinalIgnoreCase)) continue;
                    lines.Add(line);
                    if (lines.Count >= 30) break;
                }
            }
            File.WriteAllLines(p, lines.ToArray(), new UTF8Encoding(false));
        }
        catch { }
    }

    static string ReadTextShared(string path)
    {
        try
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete))
            using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                return sr.ReadToEnd();
        }
        catch { return null; }
    }

    static int FreeUdpPort()
    {
        try
        {
            using (UdpClient u = new UdpClient(0))
                return ((IPEndPoint)u.Client.LocalEndPoint).Port;
        }
        catch { return 22003; }
    }

    static int FreeTcpPort()
    {
        try
        {
            TcpListener l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int p = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return p;
        }
        catch { return 22005; }
    }

    static void KillTree(Process p)
    {
        if (p == null) return;
        try
        {
            if (!p.HasExited)
            {
                ProcessStartInfo psi = new ProcessStartInfo("taskkill", "/F /T /PID " + p.Id);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                Process k = Process.Start(psi);
                if (k != null) k.WaitForExit(5000);
            }
        }
        catch { }
        try { if (!p.HasExited) p.Kill(); } catch { }
    }

    // ------------------------------------------------------------- crypto -----
    static byte[] TeaDecode(byte[] data, byte[] key)
    {
        int n = data.Length / 4;
        uint[] v = new uint[n];
        Buffer.BlockCopy(data, 0, v, 0, n * 4);

        byte[] kb = new byte[16];
        int kn = Math.Min(key.Length, 16);
        Array.Copy(key, kb, kn);
        uint[] k = new uint[4];
        Buffer.BlockCopy(kb, 0, k, 0, 16);

        uint[] add1 = new uint[32];
        uint[] add2 = new uint[32];
        uint s = SUM0;
        for (int r = 0; r < 32; r++)
        {
            add1[r] = unchecked(s + k[(s >> 11) & 3]);
            s = unchecked(s - DELTA);
            add2[r] = unchecked(s + k[s & 3]);
        }

        uint p = v[n - 1];
        for (int o = n - 2; o >= 0; o--)
        {
            uint q = v[o];
            for (int r = 0; r < 32; r++)
            {
                p = unchecked(p - (unchecked((((q << 4) ^ (q >> 5)) + q)) ^ add1[r]));
                q = unchecked(q - (unchecked((((p << 4) ^ (p >> 5)) + p)) ^ add2[r]));
            }
            v[o] = q;
        }

        int outLen = (n - 1) * 4;
        byte[] outb = new byte[outLen];
        Buffer.BlockCopy(v, 0, outb, 0, outLen);
        return outb;
    }

    // ------------------------------------------------------------- verify -----
    static bool Verify(byte[] pt, string ext)
    {
        if (pt == null || pt.Length < 12) return false;

        if (ext == "col")
        {
            if (pt[0] == (byte)'C' && pt[1] == (byte)'O' && pt[2] == (byte)'L') return true;
            return false;
        }
        if (ext == "dff")
        {
            if (pt[0] == 0x10 && pt[1] == 0 && pt[2] == 0 && pt[3] == 0) return true;
            return false;
        }
        if (ext == "txd")
        {
            if (pt[0] == 0x16 && pt[1] == 0 && pt[2] == 0 && pt[3] == 0) return true;
            return false;
        }
        // unknown extension: accept anything that is not all zeroes
        for (int i = 0; i < Math.Min(pt.Length, 64); i++)
            if (pt[i] != 0) return true;
        return false;
    }

    static byte[] TrimPadding(byte[] pt, string ext)
    {
        try
        {
            if (pt.Length >= 8 && ext == "col" &&
                pt[0] == (byte)'C' && pt[1] == (byte)'O' && pt[2] == (byte)'L')
            {
                long total = 8L + (long)BitConverter.ToUInt32(pt, 4);
                if (total > 8 && total <= pt.Length && pt.Length - total <= 16)
                    return Take(pt, (int)total);
            }
            else if (pt.Length >= 12 && (ext == "dff" || ext == "txd") &&
                     pt[8] == 0xFF && pt[9] == 0xFF && pt[10] == 0x03 && pt[11] == 0x18)
            {
                long total = 12L + (long)BitConverter.ToUInt32(pt, 4);
                if (total > 12 && total <= pt.Length && pt.Length - total <= 16)
                    return Take(pt, (int)total);
            }
        }
        catch { }

        // fallback: remove at most 8 trailing zero bytes
        int end = pt.Length;
        int removed = 0;
        while (end > 0 && pt[end - 1] == 0 && removed < 8) { end--; removed++; }
        if (removed > 0 && end >= 12) return Take(pt, end);
        return pt;
    }

    static byte[] Take(byte[] a, int n)
    {
        byte[] r = new byte[n];
        Array.Copy(a, r, n);
        return r;
    }

    // -------------------------------------------------------------- files -----
    static List<string> FindPcrypt(string target)
    {
        List<string> list = new List<string>();
        if (File.Exists(target))
        {
            if (target.EndsWith(".pcrypt", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(Path.GetFileName(target), "key.pcrypt", StringComparison.OrdinalIgnoreCase))
                list.Add(target);
            return list;
        }

        ScanDir(target, list);
        list.Sort(StringComparer.OrdinalIgnoreCase);
        return list;
    }

    static void ScanDir(string dir, List<string> list)
    {
        try
        {
            foreach (string f in Directory.GetFiles(dir, "*.pcrypt"))
            {
                string nm = Path.GetFileName(f);
                if (string.Equals(nm, "key.pcrypt", StringComparison.OrdinalIgnoreCase)) continue;
                // skip files inside the output folder
                if (IsInside(f, outDir)) continue;
                list.Add(f);
            }
            foreach (string d in Directory.GetDirectories(dir))
            {
                string nm = Path.GetFileName(d);
                if (string.Equals(nm, OUT_DIR, StringComparison.OrdinalIgnoreCase)) continue;
                if (IsInside(d, outDir)) continue;
                ScanDir(d, list);
            }
        }
        catch { }
    }

    static bool IsInside(string path, string dir)
    {
        try
        {
            string p = Path.GetFullPath(path).TrimEnd('\\') + "\\";
            string d = Path.GetFullPath(dir).TrimEnd('\\') + "\\";
            return p.StartsWith(d, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    static bool IsInsideOrEqual(string path, string dir)
    {
        try
        {
            string p = Path.GetFullPath(path).TrimEnd('\\');
            string d = Path.GetFullPath(dir).TrimEnd('\\');
            if (string.Equals(p, d, StringComparison.OrdinalIgnoreCase)) return true;
            return (p + "\\").StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    static string RelPath(string root, string file)
    {
        try
        {
            if (File.Exists(root)) return Path.GetFileName(file);
            string r = Path.GetFullPath(root).TrimEnd('\\') + "\\";
            string f = Path.GetFullPath(file);
            if (f.StartsWith(r, StringComparison.OrdinalIgnoreCase))
                return f.Substring(r.Length);
        }
        catch { }
        return Path.GetFileName(file);
    }

    static string ExtOf(string file)
    {
        string b = file;
        if (b.EndsWith(".pcrypt", StringComparison.OrdinalIgnoreCase))
            b = b.Substring(0, b.Length - 7);
        string e = Path.GetExtension(b);
        if (e.StartsWith(".")) e = e.Substring(1);
        return e.ToLowerInvariant();
    }

    static long SafeSize(string file)
    {
        try { return new FileInfo(file).Length; } catch { return 0; }
    }

    static string SizeText(long n)
    {
        if (n >= 1024L * 1024L) return string.Format("{0:0.00} MB", n / 1048576.0);
        if (n >= 1024L) return string.Format("{0:0.0} KB", n / 1024.0);
        return n + " B";
    }

    static string Shorten(string s, int n)
    {
        if (s.Length <= n) return s;
        return s.Substring(0, Math.Max(0, n - 3)) + "...";
    }
}
