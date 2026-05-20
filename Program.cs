using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace QuickSheetWhois
{
    class Program
    {
        static readonly Dictionary<string, (DateTime fetched, string[] lines)> Cache = new();
        static readonly TimeSpan CacheTtl = TimeSpan.FromHours(1);
        static readonly object CacheLock = new();

        static readonly Dictionary<string, string> WhoisServers = new(StringComparer.OrdinalIgnoreCase)
        {
            { "com",  "whois.verisign-grs.com"   },
            { "net",  "whois.verisign-grs.com"   },
            { "org",  "whois.pir.org"             },
            { "io",   "whois.nic.io"              },
            { "co",   "whois.nic.co"              },
            { "dev",  "whois.nic.google"          },
            { "app",  "whois.nic.google"          },
            { "page", "whois.nic.google"          },
            { "uk",   "whois.nic.uk"              },
            { "de",   "whois.denic.de"            },
            { "fr",   "whois.nic.fr"              },
            { "nl",   "whois.domain-registry.nl"  },
            { "eu",   "whois.eu"                  },
            { "au",   "whois.auda.org.au"         },
            { "ca",   "whois.cira.ca"             },
            { "jp",   "whois.jprs.jp"             },
            { "cn",   "whois.cnnic.cn"            },
            { "ru",   "whois.tcinet.ru"           },
            { "br",   "whois.registro.br"         },
            { "in",   "whois.registry.in"         },
            { "us",   "whois.nic.us"              },
            { "info", "whois.afilias.net"         },
            { "biz",  "whois.biz"                 },
            { "tech", "whois.nic.tech"            },
            { "ai",   "whois.nic.ai"              },
            { "me",   "whois.nic.me"              },
            { "tv",   "whois.nic.tv"              },
        };


        static bool IsIpAddress(string s) =>
            Regex.IsMatch(s, @"^\d{1,3}(\.\d{1,3}){3}$") ||
            Regex.IsMatch(s, @"^[0-9a-fA-F:]{2,39}$");

        static string GetWhoisServer(string domain)
        {
            if (IsIpAddress(domain)) return "whois.arin.net";
            int dot = domain.LastIndexOf('.');
            string tld = dot >= 0 ? domain.Substring(dot + 1) : domain;
            return WhoisServers.TryGetValue(tld, out var srv) ? srv : "whois.iana.org";
        }

        static string[] QueryWhois(string target)
        {
            lock (CacheLock)
            {
                if (Cache.TryGetValue(target, out var hit) && DateTime.UtcNow - hit.fetched < CacheTtl)
                    return hit.lines;
            }
            try
            {
                string server = GetWhoisServer(target);
                string raw = FetchWhois(server, target);
                var referral = ParseField(raw, "refer", "whois:");
                if (!string.IsNullOrEmpty(referral) && !referral.Equals(server, StringComparison.OrdinalIgnoreCase))
                    raw = FetchWhois(referral, target);
                var lines = ParseWhoisData(target, raw);
                lock (CacheLock) Cache[target] = (DateTime.UtcNow, lines);
                return lines;
            }
            catch (Exception ex) { return new[] { $"Error: {ex.Message}" }; }
        }

        static string FetchWhois(string server, string query)
        {
            using var tcp = new TcpClient();
            tcp.Connect(server, 43);
            tcp.ReceiveTimeout = 10000;
            tcp.SendTimeout = 5000;
            using var stream = tcp.GetStream();
            var req = Encoding.ASCII.GetBytes(query + "\r\n");
            stream.Write(req, 0, req.Length);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            return reader.ReadToEnd();
        }

        static string ParseField(string raw, params string[] labels)
        {
            foreach (string label in labels)
                foreach (var line in raw.Split('\n'))
                {
                    var t = line.Trim();
                    if (t.StartsWith(label + ":", StringComparison.OrdinalIgnoreCase))
                    {
                        var v = t.Substring(label.Length + 1).Trim();
                        if (!string.IsNullOrWhiteSpace(v)) return v;
                    }
                }
            return string.Empty;
        }

        static string[] ParseWhoisData(string target, string raw)
        {
            var lines = new List<string>();
            bool isIp = IsIpAddress(target);

            if (isIp)
            {
                string netname = ParseField(raw, "NetName", "netname", "OrgName", "org-name", "descr");
                string org     = ParseField(raw, "OrgName", "org-name", "Organization", "owner");
                string country = ParseField(raw, "Country", "country");
                string cidr    = ParseField(raw, "CIDR", "inetnum", "inet6num", "route");
                string abuse   = ParseField(raw, "OrgAbuseEmail", "abuse-c", "abuse-mailbox");
                string reg     = ParseField(raw, "RegDate", "created");

                lines.Add($"\U0001F310 IP WHOIS: {target}");
                if (!string.IsNullOrEmpty(netname)) lines.Add($"  Network : {Trunc(netname, 40)}");
                if (!string.IsNullOrEmpty(org))     lines.Add($"  Org     : {Trunc(org, 40)}");
                if (!string.IsNullOrEmpty(country)) lines.Add($"  Country : {country.ToUpper()}");
                if (!string.IsNullOrEmpty(cidr))    lines.Add($"  CIDR    : {Trunc(cidr, 30)}");
                if (!string.IsNullOrEmpty(reg))     lines.Add($"  Reg.    : {Trunc(reg, 20)}");
                if (!string.IsNullOrEmpty(abuse))   lines.Add($"  Abuse   : {Trunc(abuse, 40)}");
            }
            else
            {
                string registrar = ParseField(raw, "Registrar", "registrar", "Registrar Name", "sponsoring-registrar");
                string created   = ParseField(raw, "Creation Date", "Created On", "created", "Registered On", "reg-date");
                string expires   = ParseField(raw, "Registry Expiry Date", "Expiration Date", "paid-till", "Expiry Date", "expire", "expires");
                string status    = ParseField(raw, "Domain Status", "Status", "status");

                var nameservers = new List<string>();
                foreach (var l in raw.Split('\n'))
                {
                    var t = l.Trim();
                    bool isNs = t.StartsWith("Name Server:", StringComparison.OrdinalIgnoreCase) ||
                                t.StartsWith("nserver:", StringComparison.OrdinalIgnoreCase);
                    if (isNs)
                    {
                        int colon = t.IndexOf(':');
                        if (colon >= 0)
                        {
                            var ns = t.Substring(colon + 1).Trim().ToLower();
                            if (!string.IsNullOrEmpty(ns) && nameservers.Count < 4)
                                nameservers.Add(ns);
                        }
                    }
                }

                string statusIcon = "\u26AA";
                if (status.Contains("clientTransferProhibited", StringComparison.OrdinalIgnoreCase) ||
                    status.Contains("ok", StringComparison.OrdinalIgnoreCase))
                    statusIcon = "\U0001F7E2";
                else if (status.Contains("pendingDelete", StringComparison.OrdinalIgnoreCase))
                    statusIcon = "\U0001F534";
                else if (status.Contains("redemption", StringComparison.OrdinalIgnoreCase))
                    statusIcon = "\U0001F7E0";

                string expiryLine = expires;
                if (DateTime.TryParse(expires, out var expDate))
                {
                    int daysLeft = (int)(expDate.Date - DateTime.UtcNow.Date).TotalDays;
                    string icon = daysLeft < 30 ? "\U0001F534" : daysLeft < 90 ? "\U0001F7E0" : daysLeft < 365 ? "\U0001F7E1" : "\U0001F7E2";
                    expiryLine = $"{expDate:yyyy-MM-dd} ({icon} {daysLeft}d left)";
                }

                string createdLine = created;
                if (DateTime.TryParse(created, out var crDate))
                    createdLine = crDate.ToString("yyyy-MM-dd");

                lines.Add($"\U0001F50D WHOIS: {target}");
                if (!string.IsNullOrEmpty(registrar))  lines.Add($"  Registrar : {Trunc(registrar, 38)}");
                if (!string.IsNullOrEmpty(status))     lines.Add($"  Status    : {statusIcon} {Trunc(status.Split(' ')[0], 30)}");
                if (!string.IsNullOrEmpty(createdLine)) lines.Add($"  Created   : {createdLine}");
                if (!string.IsNullOrEmpty(expiryLine))  lines.Add($"  Expires   : {expiryLine}");
                if (nameservers.Count > 0)
                    lines.Add($"  NS        : {string.Join(", ", nameservers)}");
            }

            if (lines.Count == 1) lines.Add("  (no data — domain may not exist)");
            lines.Add($"  Updated {DateTime.UtcNow:HH:mm} UTC  (1h cache)");
            return lines.ToArray();
        }

        static string Trunc(string s, int max) =>
            s.Length <= max ? s : s.Substring(0, max - 1) + "\u2026";

        static void WriteResult(string id, string[] lines)
        {
            var cells = new JsonArray();
            for (int i = 0; i < lines.Length; i++)
                cells.Add(new JsonObject { ["r"] = i, ["c"] = 0, ["v"] = lines[i] });
            var msg = new JsonObject { ["type"] = "write", ["id"] = id, ["cells"] = cells };
            Console.WriteLine(msg.ToJsonString());
        }

        static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            var reg = new JsonObject
            {
                ["type"]        = "register",
                ["name"]        = "quicksheet-whois",
                ["prefix"]      = "whois:",
                ["description"] = "WHOIS domain/IP lookup \u2014 registrar, status, expiry, nameservers",
                ["version"]     = "1.0.0"
            };
            Console.WriteLine(reg.ToJsonString());

            string? line;
            while ((line = Console.ReadLine()) != null)
            {
                line = line.Trim();
                if (string.IsNullOrEmpty(line)) continue;
                try
                {
                    var msg = JsonNode.Parse(line);
                    if (msg == null) continue;
                    var type = msg["type"]?.GetValue<string>();
                    if (type != "activate") continue;

                    var id  = msg["id"]?.GetValue<string>() ?? "";
                    var val = msg["value"]?.GetValue<string>() ?? "";
                    var target = val.Trim();
                    if (target.StartsWith("whois:", StringComparison.OrdinalIgnoreCase))
                        target = target.Substring(6).Trim();
                    if (string.IsNullOrWhiteSpace(target))
                    {
                        WriteResult(id, new[] { "Usage: whois: github.com  or  whois: 8.8.8.8" });
                        continue;
                    }
                    WriteResult(id, QueryWhois(target));
                }
                catch { }
            }
        }
    }
}
