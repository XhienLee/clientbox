# Security

## Reporting a problem
Please report a vulnerability privately, not in a public issue. Use GitHub's "Report a vulnerability" button on this repository's Security tab, or email the address on the maintainer's GitHub profile. Include what you did and what you saw. You will get an answer within a few days.

## What it protects
Files are encrypted on disk with a per-file key, and every link is a long random secret stored only as a hash. Each client sees only their own files. Files are sent as downloads and never opened in the browser.

## What the server can see
The key is stored in the same data folder as the files, so anyone who gets the whole data folder, or controls the running server, can read everything. Client names, file names and sizes are in the database in plain text. Downloads of files you share are logged (time and a keyed hash of the visitor address) for 180 days.

## Behind a proxy
Set `KIT_TRUSTED_PROXY` only to proxies you control or use. Anything else lets visitors fake their address. See the README.

## Honest limits
This is a small hobby project. It has had **no third-party security audit**, and there is no bug bounty. It is meant for small sites; run it on hosting you trust and keep PHP up to date.
