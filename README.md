# EA License Manager - Starter Kit

Drop-in license verification examples for [EA License Manager](https://ealicensemanager.com) -
a hosted licensing backend for MetaTrader (MQL4/MQL5) Expert Advisors/indicators and cTrader
cBots. Lock a license key to an account number and (optionally) a broker whitelist, verify it
with an HMAC-signed server response, and stop your EA or cBot from being cracked and re-shared.

This repo only contains client-side integration examples. The licensing backend itself is a
hosted service - you don't run or self-host anything here.

## What's in here

- **`mql/GoldSniperEA_SingleFile.mq5`** - a complete, single-file MQL4/MQL5 EA template with
  license verification wired in: account/broker binding, HMAC signature verification, and a
  signed local cache so the license check still works inside Strategy Tester (MetaTrader blocks
  `WebRequest` there entirely). `#property strict` keeps it compatible with both MQL4 and MQL5.
- **`ctrader/GoldSniperCBot_SingleFile.cs`** - the equivalent single-file cBot template for
  cTrader Automate (C#), using only the .NET base class library - no extra NuGet packages.

Both files are intentionally self-contained (no separate `.mqh` include needed) so you can paste
one file into MetaEditor or cTrader Automate and compile directly. The trading logic itself is
left empty on purpose - drop your own strategy in where marked, the license check runs
independently of it.

## Quick start

1. [Create a free demo account](https://ealicensemanager.com/login.html?view=register&role=seller) -
   no manual approval needed, you get an instant demo quota to test the full flow.
2. Open your dashboard's **API Integration** tab and copy your account's unique signing secret.
3. Copy `mql/GoldSniperEA_SingleFile.mq5` (or `ctrader/GoldSniperCBot_SingleFile.cs`) into your
   own EA/cBot source, and paste your secret into `VERIFY_SIGNING_SECRET` /
   `VerifySigningSecret`.
4. Issue a license key from your dashboard and set it as the default for `InpLicenseKey`.
5. Compile. `OnInit()` (or the cBot's `OnStart()`) verifies the license immediately, then
   re-checks on a timer - an invalid, expired, or mismatched account/broker blocks execution.

Full docs, pricing, and the rest of the platform (custom domains, affiliates, reseller/enterprise
accounts) live at [ealicensemanager.com](https://ealicensemanager.com).

## Important: keep your secret private

Once you've pasted your real `VERIFY_SIGNING_SECRET` into a copy of these files, **never
distribute that source file** - only ship the compiled `.ex4`/`.ex5`/cBot binary to your
customers. If a secret ever leaks, regenerate it from your dashboard and recompile.

## Support

- Telegram: [@bensuba](https://t.me/bensuba)
- Platform: [ealicensemanager.com](https://ealicensemanager.com)

## License

The example code in this repository is MIT licensed - see [LICENSE](LICENSE). Use it, modify it,
ship it as part of your own EA/cBot.
