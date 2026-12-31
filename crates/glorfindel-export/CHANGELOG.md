# Changelog

## 0.1.0 - 2026-12-31

- First version: database snapshot with checksum to SMB folder, SFTP, FTPS or (if allowed) FTP.
- Exports reserve their names first: with `.partial` files in a folder, and with a
  `<name>.lock` folder on FTP and SFTP servers. Two exports can no longer collide.
