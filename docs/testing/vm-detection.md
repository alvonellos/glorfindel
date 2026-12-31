# Testing detection in a virtual machine

Added 2026-12-31 (Claude; asked for by alvonellos).

The automatic tests prove that a file the services call malware is found, flagged,
quarantined and restored. They use a fake service. This guide checks the real
services, first with a harmless file and then, if you want, with your own samples.

## First run: harmless

EICAR is a short text that every antivirus agrees to treat as a virus. It does nothing.

1. Make a Windows virtual machine and take a snapshot.
2. Copy `glorfindel.exe` and `scripts/vm-detection.ps1` into it.
3. Save your key: `.\glorfindel.exe set-key virustotal`
4. Run:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\vm-detection.ps1 -Glorfindel .\glorfindel.exe
   ```

Add `-Offline` to try it without a key or internet. The file is then recognised
from a local list, so this checks the program but not the online services.

`CAUGHT` for `eicar.com` means that the whole chain works. If it says `BLOCKED`,
Windows Defender deleted the file first. In the virtual machine only, exclude the
temporary folder and your samples folder in Windows Security, or turn real-time protection off, and run it again.

## With your own samples

Do this only in a virtual machine that you will roll back afterwards.

- Turn off shared folders, the shared clipboard, and drag and drop.
- Use a separate virtual network that cannot reach your other computers.
- Don't sign in to any account in it. Use a VirusTotal key that you can replace.
- Bring samples in as a password-protected archive, and unpack it inside.
- **Don't run a sample while the network is connected.** The test never runs one.
  Glorfindel needs the internet to look hashes up, so test first and disconnect
  before you run anything.
- Copy only the report out. Then roll back to the snapshot.

```powershell
powershell -ExecutionPolicy Bypass -File .\vm-detection.ps1 -Glorfindel .\glorfindel.exe -Samples C:\samples
```

Only hashes are sent, never the files.

## Reading the report

| Result | Meaning |
|---|---|
| `CAUGHT` | A source called it malicious or suspicious |
| `MISSED` | It was not found, or no source has a warning about it. The detail says which |
| `BLOCKED` | Another antivirus removed it before it could be read |

Expect some misses. Glorfindel compares hashes, so a sample that was changed by one
byte, or that nobody has reported yet, is unknown. The free VirusTotal key allows 4
lookups a minute and 500 a day, and an unanswered sample counts as missed. Add
`-WaitMinutes 30` to keep asking. Plan about one minute for every 3 samples.
Glorfindel looks up programs and scripts only, so an infected document or archive is missed too.
