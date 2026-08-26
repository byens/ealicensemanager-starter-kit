//+------------------------------------------------------------------+
//| GoldSniperEA_SingleFile.mq5                                      |
//| Single-file EA example: license check + trading logic, no        |
//| separate .mqh include needed. Just compile this file directly    |
//| into .ex5 (or save as .mq4 in MetaEditor MT4 - same content,     |
//| compatible with both thanks to #property strict).                |
//+------------------------------------------------------------------+
#property strict

// ==================== LICENSE CONFIG ====================
// VERIFY_SIGNING_SECRET is a UNIQUE secret for your developer account - copy
// it from the "API Integration" tab on your developer dashboard (already
// filled in there). Never distribute this .mq4/.mq5 source once it's
// filled in - only distribute the compiled .ex4/.ex5. If it ever leaks,
// regenerate it from the dashboard and recompile.
string LICENSE_SERVER_URL      = "https://ealicensemanager.com/api/verify";
string VERIFY_SIGNING_SECRET   = "PASTE_SECRET_FROM_YOUR_DEVELOPER_DASHBOARD";

input string InpLicenseKey     = "MT-GOLD-8888-9999"; // License key given to your client
input int    InpRecheckMinutes = 15;                  // Re-check interval (minutes)

struct LicenseResult {
   bool   isValid;
   string status;
   string message;
   string clientName;
   string expiryDate;
};

bool g_licenseValid = false;

// ==================== HELPER: JSON PARSING ====================
string JsonGetString(string json, string key) {
   string pattern = "\"" + key + "\":\"";
   int start = StringFind(json, pattern);
   if(start < 0) return "";
   start += StringLen(pattern);
   // An empty-string value ("") means the closing quote sits immediately at `start` - StringFind
   // does not reliably return a zero-distance match there, so without this check it runs on past
   // the real closing quote and grabs everything up to some unrelated later quote in the JSON
   // instead (e.g. expiry_date:"" on a lifetime license swallowing the rest of the response).
   if(StringGetCharacter(json, start) == '"') return "";
   int end = StringFind(json, "\"", start);
   if(end < 0) return "";
   return StringSubstr(json, start, end - start);
}

bool JsonGetBool(string json, string key) {
   return StringFind(json, "\"" + key + "\":true") >= 0;
}

// ==================== HELPER: PLAIN SHA-256 ====================
// CRYPT_HASH_SHA256 has been in CryptEncode() much longer than the
// CRYPT_HMAC_SHA256 mode, so this is far more broadly compatible.
void Sha256Bytes(const uchar &src[], uchar &dst[]) {
   uchar emptyKey[];
   CryptEncode(CRYPT_HASH_SHA256, src, emptyKey, dst);
}

// ==================== HELPER: MANUAL HMAC-SHA256 (RFC 2104) ====================
string HmacSha256Hex(string data, string secret) {
   int blockSize = 64;
   uchar keyBytes[], msgBytes[];
   StringToCharArray(secret, keyBytes, 0, StringLen(secret));
   StringToCharArray(data, msgBytes, 0, StringLen(data));
   // StringToCharArray has been observed to still append a trailing '\0' even with an explicit
   // count on some MT builds. A stray extra byte here silently corrupts every signature this
   // function computes (most dangerously: for a secret exactly at the 64-byte block-size boundary,
   // it pushes ArraySize past blockSize below and wrongly triggers the "hash the key down" branch
   // for a key that shouldn't be hashed) - strip it so the arrays always hold exactly the real
   // string content, regardless of that quirk.
   if(ArraySize(keyBytes) > StringLen(secret)) ArrayResize(keyBytes, StringLen(secret));
   if(ArraySize(msgBytes) > StringLen(data)) ArrayResize(msgBytes, StringLen(data));

   if(ArraySize(keyBytes) > blockSize) {
      uchar hashedKey[];
      Sha256Bytes(keyBytes, hashedKey);
      ArrayFree(keyBytes);
      ArrayCopy(keyBytes, hashedKey);
   }

   uchar keyBlock[];
   ArrayResize(keyBlock, blockSize);
   ArrayInitialize(keyBlock, 0);
   ArrayCopy(keyBlock, keyBytes, 0, 0, MathMin(ArraySize(keyBytes), blockSize));

   uchar ipad[], opad[];
   ArrayResize(ipad, blockSize);
   ArrayResize(opad, blockSize);
   for(int i = 0; i < blockSize; i++) {
      ipad[i] = (uchar)(keyBlock[i] ^ 0x36);
      opad[i] = (uchar)(keyBlock[i] ^ 0x5C);
   }

   uchar innerInput[];
   ArrayResize(innerInput, blockSize + ArraySize(msgBytes));
   ArrayCopy(innerInput, ipad, 0, 0, blockSize);
   ArrayCopy(innerInput, msgBytes, blockSize, 0, ArraySize(msgBytes));
   uchar innerHash[];
   Sha256Bytes(innerInput, innerHash);

   uchar outerInput[];
   ArrayResize(outerInput, blockSize + ArraySize(innerHash));
   ArrayCopy(outerInput, opad, 0, 0, blockSize);
   ArrayCopy(outerInput, innerHash, blockSize, 0, ArraySize(innerHash));
   uchar finalHash[];
   Sha256Bytes(outerInput, finalHash);

   if(ArraySize(finalHash) == 0) {
      Print("[LICENSE ERROR] CryptEncode(HASH_SHA256) failed.");
      return "";
   }
   string hex = "";
   for(int i = 0; i < ArraySize(finalHash); i++) hex += StringFormat("%02x", finalHash[i]);
   return hex;
}

// ==================== VERIFY RESPONSE SIGNATURE ====================
// A valid signature only proves the response was signed by the developer's own secret - it says
// nothing about WHO the response was originally issued for. Without the account/broker check
// below, a captured ALLOWED response (e.g. via a local proxy the attacker fully controls on their
// own machine) could be replayed verbatim to satisfy verification on a completely different
// trading account, silently defeating the license's max_accounts limit. The server always echoes
// back the exact account_number/broker it was sent (see account_number: accountNumber || ... in
// src/index.js), so on a genuine, non-replayed response these always match what THIS EA sent.
bool VerifySignature(string responseText, string expectedAccountNumber, string expectedBroker) {
   string status        = JsonGetString(responseText, "status");
   string licenseKey    = JsonGetString(responseText, "license_key");
   string accountNumber = JsonGetString(responseText, "account_number");
   string broker         = JsonGetString(responseText, "broker");
   string expiryDate     = JsonGetString(responseText, "expiry_date");
   string timestamp      = JsonGetString(responseText, "timestamp");
   string signature      = JsonGetString(responseText, "signature");

   if(signature == "") {
      Print("[LICENSE ERROR] Response has no signature - possible spoofed server.");
      return false;
   }

   string canonical = status + "|" + licenseKey + "|" + accountNumber + "|" + broker + "|" + expiryDate + "|" + timestamp;
   string expected = HmacSha256Hex(canonical, VERIFY_SIGNING_SECRET);

   if(expected == "" || expected != signature) {
      Print("[LICENSE ERROR] Signature mismatch - response rejected.");
      return false;
   }

   if(accountNumber != expectedAccountNumber || broker != expectedBroker) {
      Print("[LICENSE ERROR] Response account/broker does not match this terminal - possible replayed response. Rejected.");
      return false;
   }
   return true;
}

// ==================== TESTER CACHE ====================
// WebRequest cannot reach the license server from inside the Strategy Tester at all - this is a
// MetaTrader platform limitation, not fixable via Tools > Options > Expert Advisors. So a Tester
// run can never itself ask the server whether backtest is currently allowed. Instead, every
// successful, signature-verified check made from a real live/demo chart (where WebRequest works
// normally) is cached to the terminal's shared Common\Files folder, which - unlike terminal state
// such as GlobalVariables - IS visible to local Strategy Tester agents. A Tester run that can't
// reach the server falls back to this cache, but only if it's fresh: old enough and a revoked
// license or a since-disabled "Allow backtest" toggle takes effect for Tester runs too, without the
// Tester itself ever needing to reach the network.
// NOTE: there is no DLL-free way to read genuine wall-clock time from inside the Strategy Tester -
// TimeGMT(), TimeCurrent(), TimeLocal() AND GlobalVariableTime() are all overridden to follow the
// simulated backtest clock (confirmed: a backtest starting 2019.01.01 makes every one of them
// report 2019.01.01, not the real date), so a cache "max age" can't be enforced there at all - any
// comparison against the real epoch SaveLicenseCache() wrote from a live/demo chart is comparing
// two different timelines and is meaningless. So the Tester fallback below trusts any
// signature-valid cache regardless of age - the HMAC (unforgeable without this developer's secret)
// is still the real security boundary; the only thing dropped is same-day expiry of a revoked
// license's backtest access, which live/demo trading is never subject to anyway.

string LicenseCacheFileName(string licenseKey) {
   return "license_cache_" + licenseKey + ".txt";
}

void SaveLicenseCache(string licenseKey, string responseText) {
   int handle = FileOpen(LicenseCacheFileName(licenseKey), FILE_WRITE | FILE_TXT | FILE_COMMON | FILE_ANSI);
   if(handle == INVALID_HANDLE) return;
   FileWriteString(handle, IntegerToString((int)TimeGMT()) + "\n" + responseText);
   FileClose(handle);
}

// Loads the cached response and confirms it's authentic (HMAC-signed with this developer's own
// secret, so it can't be hand-edited to fake a bypass) and for the SAME license key. Deliberately
// does NOT check account/broker match against the current terminal - the Strategy Tester always
// runs on a different (simulated) account than whatever live/demo account produced the cache.
bool LoadLicenseCache(string licenseKey, LicenseResult &result) {
   string fileName = LicenseCacheFileName(licenseKey);
   if(!FileIsExist(fileName, FILE_COMMON)) return false;
   int handle = FileOpen(fileName, FILE_READ | FILE_TXT | FILE_COMMON | FILE_ANSI);
   if(handle == INVALID_HANDLE) return false;

   string cachedAt = FileReadString(handle); // kept in the file for diagnostics/future use, not used for expiry - see note above
   string responseText = "";
   while(!FileIsEnding(handle)) responseText += FileReadString(handle);
   FileClose(handle);

   string status        = JsonGetString(responseText, "status");
   string cachedKey     = JsonGetString(responseText, "license_key");
   string accountNumber = JsonGetString(responseText, "account_number");
   string broker         = JsonGetString(responseText, "broker");
   string expiryDate     = JsonGetString(responseText, "expiry_date");
   string timestamp      = JsonGetString(responseText, "timestamp");
   string signature      = JsonGetString(responseText, "signature");
   if(cachedKey != licenseKey || signature == "") return false;

   string canonical = status + "|" + cachedKey + "|" + accountNumber + "|" + broker + "|" + expiryDate + "|" + timestamp;
   string expected = HmacSha256Hex(canonical, VERIFY_SIGNING_SECRET);
   if(expected == "" || expected != signature) return false;

   if(status != "ALLOWED" || !JsonGetBool(responseText, "allow_backtest")) return false;

   result.isValid = true;
   result.status = "ALLOWED_CACHED";
   result.message = "Backtest allowed via cached license check (server unreachable from Strategy Tester).";
   result.clientName = JsonGetString(responseText, "client_name");
   result.expiryDate = expiryDate;
   return true;
}

// ==================== VERIFY LICENSE WITH SERVER ====================
bool VerifyLicense(string licenseKey, string productName, LicenseResult &result) {
   string accountNumber = IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN));
   string broker = AccountInfoString(ACCOUNT_COMPANY);
   // ACCOUNT_TRADE_MODE_REAL = live money; DEMO and CONTEST both report as "demo" here since
   // neither touches a real balance - matches the seller's "demo accounts only" license option.
   string accountType = (AccountInfoInteger(ACCOUNT_TRADE_MODE) == ACCOUNT_TRADE_MODE_REAL) ? "live" : "demo";
   bool isBacktest = MQLInfoInteger(MQL_TESTER);
   // The chart symbol this EA instance is attached to - lets a developer restrict a license to
   // specific pair(s) (e.g. "GBPCHF") from their dashboard. Sent as-is, broker-specific suffixes
   // and all (e.g. a broker's own "GBPCHF.f") - the server matches it as a substring, so an allowed entry
   // of "GBPCHF" still matches.
   string pair = _Symbol;

   string jsonPayload = StringFormat("{\"license_key\":\"%s\",\"account_number\":\"%s\",\"broker\":\"%s\",\"pair\":\"%s\",\"product_name\":\"%s\",\"account_type\":\"%s\",\"is_backtest\":%s}",
                                     licenseKey, accountNumber, broker, pair, productName, accountType, isBacktest ? "true" : "false");

   char data[];
   char resultData[];
   string resultHeaders;
   string headers = "Content-Type: application/json\r\n";

   StringToCharArray(jsonPayload, data, 0, StringLen(jsonPayload));

   ResetLastError();
   int res = WebRequest("POST", LICENSE_SERVER_URL, headers, 3000, data, resultData, resultHeaders);

   if(res == -1) {
      int err = GetLastError();
      result.isValid = false;
      result.status = "WEB_REQUEST_FAILED";
      result.message = StringFormat("WebRequest failed. Error: %d. Check Tools > Options > Expert Advisors!", err);
      Print("[LICENSE ERROR] ", result.message);
      return false;
   }

   string responseText = CharArrayToString(resultData);

   if(!VerifySignature(responseText, accountNumber, broker)) {
      result.isValid = false;
      result.status = "SIGNATURE_INVALID";
      result.message = "Server response could not be authenticated. License denied.";
      // Dump the raw payload here (not on every successful check below) - this is the case a
      // developer actually needs to see it to debug.
      Print("[LICENSE RESPONSE] Code: ", res, " | Payload: ", responseText);
      return false;
   }

   string status = JsonGetString(responseText, "status");
   if(status == "ALLOWED" && StringFind(responseText, "\"valid\":true") >= 0) {
      result.isValid = true;
      result.status = "ALLOWED";
      result.message = "License is active and valid.";
      result.clientName = JsonGetString(responseText, "client_name");
      result.expiryDate = JsonGetString(responseText, "expiry_date");
      // Refresh the Tester fallback cache on every real success, live/demo or backtest alike - see
      // the TESTER CACHE section above.
      SaveLicenseCache(licenseKey, responseText);
      return true;
   } else {
      result.isValid = false;
      result.status = status;
      result.message = "License verification denied by server.";
      Print("[LICENSE RESPONSE] Code: ", res, " | Payload: ", responseText);
      return false;
   }
}

bool CheckLicenseNow() {
   // Only log on a state change (first check, or recovering from a prior failure) - not on every
   // periodic recheck. OnTimer() calls this every InpRecheckMinutes for as long as the EA runs, so
   // printing "OK" on every single success floods the Experts log over a long session for no benefit.
   bool wasValid = g_licenseValid;
   LicenseResult lic;
   if(!VerifyLicense(InpLicenseKey, "Gold Sniper EA", lic)) {
      // WebRequest genuinely cannot reach the license server from inside the Strategy Tester (a
      // MetaTrader platform limitation - no allow-list setting fixes it). Rather than blindly
      // allowing in that case (which would bypass the license's "Allow backtest" toggle entirely -
      // the original bug) or blindly denying (which would make backtest unusable even when it IS
      // allowed), fall back to the last cached, signature-verified decision from a real live/demo
      // chart check - see the TESTER CACHE section above. No fresh-enough cache = fail closed.
      if(MQLInfoInteger(MQL_TESTER) && (lic.status == "WEB_REQUEST_FAILED" || lic.status == "SIGNATURE_INVALID")) {
         LicenseResult cached;
         if(LoadLicenseCache(InpLicenseKey, cached)) {
            g_licenseValid = true;
            Comment("");
            if(!wasValid) Print("[LICENSE] OK (cached). Client: ", cached.clientName);
            return true;
         }
      }
      g_licenseValid = false;
      Comment("EA STOPPED - License invalid (", lic.status, "): ", lic.message);
      if(wasValid) Print("[LICENSE] LOST - now invalid (", lic.status, "): ", lic.message);
      return false;
   }
   g_licenseValid = true;
   Comment("");
   if(!wasValid) Print("[LICENSE] OK. Client: ", lic.clientName, " | Expiry: ", lic.expiryDate);
   return true;
}

// ==================== EA EVENT HANDLERS ====================
int OnInit() {
   if(!CheckLicenseNow()) return(INIT_FAILED);
   EventSetTimer(InpRecheckMinutes * 60);
   return(INIT_SUCCEEDED);
}

void OnDeinit(const int reason) {
   EventKillTimer();
}

void OnTimer() {
   CheckLicenseNow();
}

void OnTick() {
   if(!g_licenseValid) return;

   // ==================== YOUR TRADING LOGIC HERE ====================
   // This example EA is intentionally empty - replace this section with
   // your actual Gold Sniper EA strategy (entry/exit signals, etc).
}
