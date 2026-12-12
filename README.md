# Shamir Secret

Split any secret (a passphrase, a seed phrase, a small file) into n shares where any k recombine it and k-1 reveal nothing. Shamir sharing over GF(256), byte by byte.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/shamir-secret.git
```

## Usage

```bash
shamir-secret split --threshold 2 --count 3
shamir-secret split --threshold 3 --count 5 --file backup.bin
shamir-secret combine <share1> <share2>
```

## Notes

- Shares carry a checksum of the secret, so a wrong or corrupted share set fails loudly instead of returning garbage.
- For seed phrases specifically, SLIP39 tools add wordlists and passphrases; this is the generic byte-level version for everything else.

## License

MIT
