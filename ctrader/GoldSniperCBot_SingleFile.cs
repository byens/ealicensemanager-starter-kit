//+------------------------------------------------------------------+
//| License-protected cBot template                                  |
//| Complete single file - paste directly into cTrader Automate's    |
//| cBot editor as a new cBot (.cs) and build. No extra NuGet         |
//| packages required - only System.Net.Http and                     |
//| System.Security.Cryptography from the .NET base class library.   |
//|                                                                    |
//| VerifySigningSecret below is YOUR OWN secret, unique to your      |
//| developer account - never distribute this source once it's filled|
//| in, only the compiled cBot. If it ever leaks, regenerate it       |
//| from the developer dashboard's API Integration tab and rebuild.   |
//+------------------------------------------------------------------+
using System;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using cAlgo.API;

namespace cAlgo.Robots
{
    // AccessRights.FullAccess is required so the cBot is allowed to make outbound HTTP calls.
    [Robot(TimeZone = TimeZones.UTC, AccessRights = AccessRights.FullAccess)]
    public class GoldSniperCBot : Robot
    {
        // Configure your License Server endpoint URL
        private const string LicenseServerUrl = "https://ealicensemanager.com/api/verify";

        // Your account's own signing secret - do not share this file once this is filled in.
        private const string VerifySigningSecret = "__VERIFY_SECRET__";

        [Parameter("License Key", DefaultValue = "MT-GOLD-8888-9999")]
        public string InpLicenseKey { get; set; }

        [Parameter("Re-check Interval (minutes)", DefaultValue = 1440)]
        public int InpRecheckMinutes { get; set; }

        private static readonly HttpClient _http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        private bool _licenseValid;

        private class LicenseResult
        {
            public bool IsValid;
            public string Status = "";
            public string Message = "";
            public string ClientName = "";
            public string ExpiryDate = "";
        }

        //+------------------------------------------------------------------+
        //| cBot event handlers: check once in OnStart() + periodic re-check |
        //| via OnTimer(). Periodic re-checking means a single check point   |
        //| (OnStart only) isn't enough - the cBot must keep re-verifying so  |
        //| it stops trading as soon as a later check finds it invalid.      |
        //+------------------------------------------------------------------+
        protected override void OnStart()
        {
            if (!CheckLicenseNow())
            {
                Stop();
                return;
            }
            Timer.Start(TimeSpan.FromMinutes(InpRecheckMinutes));
        }

        protected override void OnTimer()
        {
            CheckLicenseNow(); // updates _licenseValid, doesn't crash the cBot outright
        }

        protected override void OnTick()
        {
            if (!_licenseValid) return; // don't open/manage positions while unlicensed

            // ==================== YOUR TRADING LOGIC HERE ====================
            // Replace this section with your actual cBot strategy (entry/exit signals, etc).
        }

        protected override void OnStop()
        {
            Timer.Stop();
        }

        private bool CheckLicenseNow()
        {
            // Only log the "OK" line on a state change (first check, or recovering from a prior
            // failure) - not on every periodic recheck. Timer_Tick calls this repeatedly for as long
            // as the cBot runs, so printing "OK" on every single success floods the log for no
            // benefit - denials still print every time.
            bool wasValid = _licenseValid;
            var lic = VerifyLicense(InpLicenseKey, "My cBot");
            if (!lic.IsValid)
            {
                _licenseValid = false;
                Print("[LICENSE] Denied: {0} - {1}", lic.Status, lic.Message);
                return false;
            }
            _licenseValid = true;
            if (!wasValid) Print("[LICENSE] OK. Client: {0} | Expiry: {1}", lic.ClientName, lic.ExpiryDate);
            return true;
        }

        //+------------------------------------------------------------------+
        //| Primary License Verification Function                            |
        //+------------------------------------------------------------------+
        private LicenseResult VerifyLicense(string licenseKey, string productName)
        {
            var result = new LicenseResult();
            string accountNumber = Account.Number.ToString();
            string broker = Account.BrokerName;
            string accountType = Account.IsLive ? "live" : "demo";
            bool isBacktest = IsBacktesting;
            // The symbol this cBot instance is attached to - lets a developer restrict a license to
            // specific pair(s) (e.g. "GBPCHF") from their dashboard. Sent as-is, broker-specific
            // suffixes and all (e.g. a broker's own "GBPCHF.f") - the server matches it as a substring, so an
            // allowed entry of "GBPCHF" still matches.
            string pair = Symbol.Name;

            string jsonPayload = "{\"license_key\":\"" + licenseKey + "\",\"account_number\":\"" + accountNumber +
                "\",\"broker\":\"" + EscapeJson(broker) + "\",\"pair\":\"" + EscapeJson(pair) + "\",\"product_name\":\"" + EscapeJson(productName) +
                "\",\"account_type\":\"" + accountType + "\",\"is_backtest\":" + (isBacktest ? "true" : "false") + "}";

            string responseText;
            try
            {
                // Task.Run + ConfigureAwait(false), then block on .Result: avoids deadlocking the
                // cBot's own synchronization context while still doing a synchronous-looking call.
                responseText = Task.Run(async () =>
                {
                    var content = new StringContent(jsonPayload, Encoding.UTF8, "application/json");
                    var response = await _http.PostAsync(LicenseServerUrl, content).ConfigureAwait(false);
                    return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                }).Result;
            }
            catch (Exception ex)
            {
                result.IsValid = false;
                result.Status = "WEB_REQUEST_FAILED";
                result.Message = "HTTP request failed: " + ex.Message;
                Print("[LICENSE ERROR] {0}", result.Message);
                return result;
            }

            // Verify the signature FIRST - never trust "valid":true from an unsigned/mis-signed response.
            if (!VerifySignature(responseText, accountNumber, broker))
            {
                result.IsValid = false;
                result.Status = "SIGNATURE_INVALID";
                result.Message = "Server response could not be authenticated. License denied.";
                // Dump the raw payload here (not on every successful check below) - this is the
                // case a developer actually needs to see it to debug.
                Print("[LICENSE SERVER RESPONSE] {0}", responseText);
                return result;
            }

            string status = JsonGetString(responseText, "status");
            if (status == "ALLOWED" && responseText.Contains("\"valid\":true"))
            {
                result.IsValid = true;
                result.Status = "ALLOWED";
                result.Message = "License is active and valid.";
                result.ClientName = JsonGetString(responseText, "client_name");
                result.ExpiryDate = JsonGetString(responseText, "expiry_date");
            }
            else
            {
                result.IsValid = false;
                result.Status = status;
                result.Message = "License verification denied by server.";
                Print("[LICENSE SERVER RESPONSE] {0}", responseText);
            }
            return result;
        }

        //+------------------------------------------------------------------+
        //| Verify the server's HMAC signature BEFORE trusting anything else |
        //| in the response - this is what stops a spoofed/local fake server |
        //| from just replying "valid":true without knowing your secret.     |
        //| The account/broker check at the end matters just as much: without|
        //| it, a captured genuine ALLOWED response (e.g. via a local proxy) |
        //| could be replayed to a DIFFERENT trading account and still pass, |
        //| silently defeating this license's max_accounts limit. The server |
        //| always echoes back the exact account_number/broker it was sent,  |
        //| so on a real (non-replayed) response these always match.         |
        //+------------------------------------------------------------------+
        private bool VerifySignature(string responseText, string expectedAccountNumber, string expectedBroker)
        {
            string status = JsonGetString(responseText, "status");
            string licenseKey = JsonGetString(responseText, "license_key");
            string accountNumber = JsonGetString(responseText, "account_number");
            string broker = JsonGetString(responseText, "broker");
            string expiryDate = JsonGetString(responseText, "expiry_date");
            string timestamp = JsonGetString(responseText, "timestamp");
            string signature = JsonGetString(responseText, "signature");

            if (string.IsNullOrEmpty(signature))
            {
                Print("[LICENSE ERROR] Response has no signature - possible spoofed server.");
                return false;
            }

            string canonical = status + "|" + licenseKey + "|" + accountNumber + "|" + broker + "|" + expiryDate + "|" + timestamp;
            string expected = HmacSha256Hex(canonical, VerifySigningSecret);

            if (string.IsNullOrEmpty(expected) || expected != signature)
            {
                Print("[LICENSE ERROR] Signature mismatch - response rejected (possibly forged).");
                return false;
            }

            if (accountNumber != expectedAccountNumber || broker != expectedBroker)
            {
                Print("[LICENSE ERROR] Response account/broker does not match this instance - possible replayed response. Rejected.");
                return false;
            }
            return true;
        }

        private static string HmacSha256Hex(string data, string secret)
        {
            using (var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
                var sb = new StringBuilder(hash.Length * 2);
                foreach (byte b in hash) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        //+------------------------------------------------------------------+
        //| Extract a string value from flat JSON: find "key":"value"        |
        //+------------------------------------------------------------------+
        private static string JsonGetString(string json, string key)
        {
            string pattern = "\"" + key + "\":\"";
            int start = json.IndexOf(pattern, StringComparison.Ordinal);
            if (start < 0) return "";
            start += pattern.Length;
            int end = json.IndexOf('"', start);
            if (end < 0) return "";
            return json.Substring(start, end - start);
        }

        private static string EscapeJson(string s)
        {
            return (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"");
        }
    }
}
