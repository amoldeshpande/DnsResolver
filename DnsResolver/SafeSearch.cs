using System.Net;

internal static class SafeSearch
{
    private static readonly string[] providers = ["Bing", "DuckDuckGo", "Ecosia", "Google", "Pixabay", "Yandex", "YouTube"];
    private static readonly Dictionary<string, (int Provider, RewriteRules.Record Answer)> hosts = CreateHosts();

    public static int ReadProviders(string[]? names)
    {
        int mask = 0;
        foreach (string name in names ?? [])
        {
            int index = Array.IndexOf(providers, name);
            if (index < 0)
                throw new ArgumentException($"Unknown Safe Search provider: {name}.");
            mask |= 1 << index;
        }
        return mask;
    }

    public static RewriteRules.Record? Match(ReadOnlySpan<char> host, ushort type, int enabled)
    {
        if (enabled == 0 || type is not (1 or 28 or 65) ||
            !hosts.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(host, out var entry) ||
            (enabled & entry.Provider) == 0)
            return null;
        return entry.Answer;
    }

    private static Dictionary<string, (int, RewriteRules.Record)> CreateHosts()
    {
        // Provider DNS hostnames and targets from AdGuard Home v1.0.0's Safe Search catalog.
        var result = new Dictionary<string, (int, RewriteRules.Record)>(StringComparer.OrdinalIgnoreCase);
        Add(0, 5, "strict.bing.com", """
            www.bing.com edgeservices.bing.com
            """);
        Add(1, 5, "safe.duckduckgo.com", """
            duckduckgo.com start.duckduckgo.com www.duckduckgo.com
            """);
        Add(2, 5, "strict-safe-search.ecosia.org", """
            www.ecosia.org
            """);
        Add(3, 5, "forcesafesearch.google.com", """
            www.google.ad www.google.ae www.google.al www.google.am
            www.google.as www.google.at www.google.az www.google.ba
            www.google.be www.google.bf www.google.bg www.google.bi
            www.google.bj www.google.bs www.google.bt www.google.by
            www.google.ca www.google.cat www.google.cd www.google.cf
            www.google.cg www.google.ch www.google.ci www.google.cl
            www.google.cm www.google.cn www.google.co www.google.co.ao
            www.google.co.bw www.google.co.ck www.google.co.cr www.google.co.id
            www.google.co.il www.google.co.in www.google.co.jp www.google.co.ke
            www.google.co.kr www.google.co.ls www.google.co.ma www.google.co.mz
            www.google.co.nz www.google.co.th www.google.co.tz www.google.co.ug
            www.google.co.uk www.google.co.uz www.google.co.ve www.google.co.vi
            www.google.co.za www.google.co.zm www.google.co.zw www.google.com.af
            www.google.com.ag www.google.com.ai www.google.com.ar www.google.com.au
            www.google.com.bd www.google.com.bh www.google.com.bn www.google.com.bo
            www.google.com.br www.google.com.bz www.google.com.co www.google.com.cu
            www.google.com.cy www.google.com.do www.google.com.ec www.google.com.eg
            www.google.com.et www.google.com.fj www.google.com.gh www.google.com.gi
            www.google.com.gt www.google.com.hk www.google.com.jm www.google.com.kh
            www.google.com.kw www.google.com.lb www.google.com.ly www.google.com.mm
            www.google.com.mt www.google.com.mx www.google.com.my www.google.com.na
            www.google.com.nf www.google.com.ng www.google.com.ni www.google.com.np
            www.google.com.om www.google.com.pa www.google.com.pe www.google.com.pg
            www.google.com.ph www.google.com.pk www.google.com.pr www.google.com.py
            www.google.com.qa www.google.com.sa www.google.com.sb www.google.com.sg
            www.google.com.sl www.google.com.sv www.google.com.tj www.google.com.tr
            www.google.com.tw www.google.com.ua www.google.com.uy www.google.com.vc
            www.google.com.vn www.google.com www.google.cv www.google.cz
            www.google.de www.google.dj www.google.dk www.google.dm
            www.google.dz www.google.ee www.google.es www.google.fi
            www.google.fm www.google.fr www.google.ga www.google.ge
            www.google.gg www.google.gl www.google.gm www.google.gp
            www.google.gr www.google.gy www.google.hn www.google.hr
            www.google.ht www.google.hu www.google.ie www.google.im
            www.google.iq www.google.is www.google.it www.google.je
            www.google.jo www.google.kg www.google.ki www.google.kz
            www.google.la www.google.li www.google.lk www.google.lt
            www.google.lu www.google.lv www.google.md www.google.me
            www.google.mg www.google.mk www.google.ml www.google.mn
            www.google.ms www.google.mu www.google.mv www.google.mw
            www.google.ne www.google.nl www.google.no www.google.nr
            www.google.nu www.google.pl www.google.pn www.google.ps
            www.google.pt www.google.ro www.google.rs www.google.ru
            www.google.rw www.google.sc www.google.se www.google.sh
            www.google.si www.google.sk www.google.sm www.google.sn
            www.google.so www.google.sr www.google.st www.google.td
            www.google.tg www.google.tk www.google.tl www.google.tm
            www.google.tn www.google.to www.google.tt www.google.vg
            www.google.vu www.google.ws
            """);
        Add(4, 5, "safesearch.pixabay.com", """
            pixabay.com
            """);
        Add(5, 1, "213.180.193.56", """
            www.xn--d1acpjx3f.xn--p1ai www.ya.ru www.yandex.az www.yandex.by
            www.yandex.co.il www.yandex.com.am www.yandex.com.ge www.yandex.com.ru
            www.yandex.com.tr www.yandex.com www.yandex.de www.yandex.ee
            www.yandex.eu www.yandex.fi www.yandex.fr www.yandex.kz
            www.yandex.lt www.yandex.lv www.yandex.md www.yandex.net
            www.yandex.org www.yandex.pl www.yandex.ru www.yandex.tj
            www.yandex.tm www.yandex.uz xn--d1acpjx3f.xn--p1ai ya.ru
            yandex.az yandex.by yandex.co.il yandex.com.am
            yandex.com.ge yandex.com.ru yandex.com.tr yandex.com
            yandex.de yandex.ee yandex.eu yandex.fi
            yandex.fr yandex.kz yandex.lt yandex.lv
            yandex.md yandex.net yandex.org yandex.pl
            yandex.ru yandex.tj yandex.tm yandex.uz
            """);
        Add(6, 5, "restrictmoderate.youtube.com", """
            www.youtube.com m.youtube.com youtubei.googleapis.com youtube.googleapis.com
            www.youtube-nocookie.com
            """);
        return result;

        void Add(int provider, ushort type, string value, string domains)
        {
            byte[] data = type == 5 ? RewriteRules.EncodeName(value) : IPAddress.Parse(value).GetAddressBytes();
            var answer = new RewriteRules.Record(type, value, data, 0, 0);
            foreach (string domain in domains.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                result.Add(domain, (1 << provider, answer));
        }
    }
}
