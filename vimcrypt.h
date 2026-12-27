#ifndef VIMCRYPT_H
#define VIMCRYPT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sodium.h>

/*
 * File format, as written by Vim (see crypt.c, bufwrite.c in the Vim source):
 *
 *   12 bytes  magic, "VimCrypt~04!" (xchacha20) or "VimCrypt~05!" (xchacha20v2)
 *   16 bytes  salt for the key derivation
 *    8 bytes  seed (unused by the xchacha20 methods)
 *   -- xchacha20v2 only, all little endian --
 *    8 bytes  opslimit
 *    8 bytes  memlimit
 *    4 bytes  algorithm
 *   -- missing if the encrypted buffer was empty --
 *   24 bytes  secretstream header
 *   n chunks  each one is the message plus 17 bytes (crypto_..._ABYTES)
 *
 * The chunk length is not stored.  It is normally 8192 bytes of message, but:
 * - The last chunk is shorter.  If the text is a multiple of 8192 bytes, the
 *   last chunk is a full one and Vim does not set TAG_FINAL on it.
 * - With 'bomb' set, the BOM is a chunk of its own.
 * - When 'fileencoding' differs from 'encoding', Vim encrypts after converting
 *   8192 bytes, so that chunks can have any length.
 * Vim itself fails to read files of the last two kinds.
 */
#define VIM_MAGIC_LEN 12
#define VIM_SALT_LEN crypto_pwhash_SALTBYTES // 16
#define VIM_SEED_LEN 8
#define VIM_PARAM_LEN 20

// Vim's WRITEBUFSIZE
#define DEFAULT_BLOCK_SIZE 8192
#define MAX_BLOCK_SIZE (16 * 1024 * 1024)

typedef enum {
  xchacha20 = 1,
  xchacha20v2
} vimcrypt_version_t;

// Print details about the processed file to stderr
extern int verbose;

const char *version_name(vimcrypt_version_t version);

/*
 * Encrypt/decrypt everything from "in" to "out", both opened in binary mode.
 * Problems are reported on stderr.  Return 0 on success, -1 on failure.
 * When decrypting fails, "out" may have received the text up to the bad chunk.
 */
int vim_encrypt(FILE *in, FILE *out, const char *key,
                vimcrypt_version_t version, size_t block_size);
int vim_decrypt(FILE *in, FILE *out, const char *key, size_t block_size);

/*
 * Print the cryptmethod and key derivation parameters of the encrypted file
 * "in" to "out".  This does not need the key.  Return 0 on success, -1 on
 * failure.
 */
int vim_info(FILE *in, FILE *out);

#endif
