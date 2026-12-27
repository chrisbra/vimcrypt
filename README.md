
# A small project to play around with libsodium

## The idea

Learn something about [libsodium][1], which is now also part of Vim (see [patch 8.2.3022][2]). 

So here is a small utility, that let's you encrypt and decrypt messages, that can also be read by Vim.

You can use the old and new Vim cryptmethod:
- cryptmethod: 'xchacha20'   - cryptmethod 'xchacha20', requires vim 8.2.3022
- cryptmethod: 'xchacha20v2' - new cryptmethod, requires [Vim v9.0.1481][3]

### Install

```sh
~$ apt install libsodium-dev # libsodium is required to build
~$ git clone https://github.com/chrisbra/vimcrypt
~$ cd vimcrypt; make
```

### Different Xchacha20 Versions

The difference between the [new xchacha20v2][3] and the [old xchacha20][2] is basically, that the new method also stores the parameters
required for correct key-derivation:

    - opslimit: the maximum amount of computations to perform. By default, this is OPSLIMIT_INTERACTIVE.
    - memlimit: the amount of memory you want to reserve for password hashing. By default, this is MEMLIMIT_INTERACTIVE
    - alg:      the algorithm used for the key derivation. By default, this is '2' (ARGON2ID13)

### Usage

```sh
~$ vimcrypt encrypt file                  # encrypt, writes file.enc
~$ vimcrypt decrypt file.enc              # decrypt to the terminal
~$ vimcrypt decrypt file.enc > file.txt   # decrypt into a file
~$ vimcrypt info file.enc                 # show the encryption parameters
```

When encrypting, it will leave your precious input files alone and write the encrypted file to the same name with the suffix `.enc` added.
An already existing `.enc` file will be overwritten.

The key is read from standard input. Only the decrypted text is written to standard output, everything else goes to standard error.
The exit status is 0 on success, 1 on failure and 2 for invalid arguments.
If decryption fails in the middle of a file, the text before the bad block has already been written.

`vimcrypt info` shows the cryptmethod, the parameters for the key derivation, the salt and the seed. It does not need the key.
The old xchacha20 method does not store the parameters, so the defaults of libsodium are shown and marked as such.

#### Arguments:

```
-h        -  show help
-v        -  be verbose
-b <nr>   -  Use <nr> as block size (default: 8192)
-V 1      -  Encrypt using xchacha20 (old) libsodium version
-V 2      -  Encrypt using xchacha20v2 libsodium vim version (default)
```

When decrypting, the version is detected from the file.

Vim uses a block size of 8192 bytes. Vim cannot read files larger than the block size that have been encrypted using a different one.
Decrypting also needs the same `-b` value if it was larger than 32768, smaller block sizes will be found automatically.

### Files that Vim cannot read back

Vim fails to read some files it has written itself, usually with `E1200: Decryption failed!` (seen with Vim 9.2.1345):

- files written with `'bomb'` set
- files larger than 8K, for which `'fileencoding'` is different from `'encoding'` (e.g. latin1 or utf-16)
- xchacha20 (old) files with 8193 to 8195 bytes of text; for 8195 bytes Vim shows an empty buffer without an error

In the first two cases the blocks are not 8192 bytes, in the last one Vim reads too much for the first block.

`vimcrypt decrypt` can read those files.

### Development

- `vimcrypt.h`: description of the file format, interface of `crypt.c`
- `crypt.c`: reading and writing the encrypted files
- `vimcrypt.c`: command line handling
- `tests/`: run `make check`, this includes decrypting files written by Vim.
  `make check-vim` checks that Vim can read files written by vimcrypt, use `VIM=path/to/vim` for a specific Vim
- `.github/workflows/ci.yml`: runs the tests on Linux, macOS and Windows for every push to main and pull request

License & Copyright
-------

The GPL 2 License applies.
© 2021 by Christian Brabandt

__NO WARRANTY, EXPRESS OR IMPLIED.  USE AT-YOUR-OWN-RISK__

[1]: https://doc.libsodium.org/
[2]: https://github.com/vim/vim/releases/tag/v8.2.3022
[3]: https://github.com/vim/vim/releases/tag/v9.0.1481

