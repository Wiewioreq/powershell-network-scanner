# PowerShell Network Scanner

Windows GUI network scanner with parallel ping sweep, IP addresses, MAC, vendor (IEEE OUI), hostname resolution and CSV export. No fixed 50-device result limit.

## Running locally

```sh
powershell -File .\networkscav4.ps1
```

Scan only networks you own or have permission to administer. OUI lookup uses public sources; review the optional online vendor lookup before enabling it.

## Security

Configure placeholders locally; never commit secrets, generated reports or customer files. This source snapshot has undergone static review; integration and production tests have not been run.
