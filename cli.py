# cli/cli.py
import argparse
from sdes.sdes import encrypt_text, decrypt_text, brute_force

def main():
    parser = argparse.ArgumentParser(description="S-DES CLI tool")
    sub = parser.add_subparsers(dest='cmd')

    enc = sub.add_parser('encrypt')
    enc.add_argument('plaintext', help='plaintext string (ASCII)')
    enc.add_argument('key10', help='10-bit key string like 1010000010')

    dec = sub.add_parser('decrypt')
    dec.add_argument('cipherhex', help='ciphertext as hex bytes, e.g. 3f2a')
    dec.add_argument('key10', help='10-bit key string')

    bf = sub.add_parser('brute')
    bf.add_argument('--plaintext', help='known plaintext (optional)')
    bf.add_argument('--cipherhex', help='ciphertext hex (optional)')

    args = parser.parse_args()

    if args.cmd == 'encrypt':
        print(encrypt_text(args.plaintext, args.key10))
    elif args.cmd == 'decrypt':
        print(decrypt_text(args.cipherhex, args.key10))
    elif args.cmd == 'brute':
        res = brute_force(args.plaintext, args.cipherhex)
        print("Found", len(res), "candidates (showing up to 20):")
        for k,p in res[:20]:
            print(k, p)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
