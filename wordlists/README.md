# Wordlists

reconaut ships a small built-in content-discovery wordlist (see
`reconaut.native.wordlists.COMMON_PATHS`) so it works out of the box.

For real engagements, drop a larger list here (this directory is git-ignored except
for this file) and point reconaut at it:

```bash
reconaut scan example.com --active --config my.yaml   # with `wordlist: wordlists/big.txt`
```

Recommended source: [SecLists](https://github.com/danielmiessler/SecLists), e.g.
`Discovery/Web-Content/raft-medium-directories.txt`.
