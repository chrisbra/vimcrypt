/*
 * Reading and writing the Vim xchacha20 and xchacha20v2 file formats.
 * See vimcrypt.h for a description of the format.
 */
#include "vimcrypt.h"

#include <stdlib.h>
#include <string.h>

#define KEY_LEN crypto_secretstream_xchacha20poly1305_KEYBYTES
#define STREAM_HEADER_LEN crypto_secretstream_xchacha20poly1305_HEADERBYTES
#define CHUNK_OVERHEAD crypto_secretstream_xchacha20poly1305_ABYTES
#define TAG_FINAL crypto_secretstream_xchacha20poly1305_TAG_FINAL

// Longest message to look for when a chunk does not have the expected length.
// Converting 8192 bytes to UCS-4 results in at most four times the size.
#define MAX_SEARCH_LEN (4 * DEFAULT_BLOCK_SIZE)

typedef crypto_secretstream_xchacha20poly1305_state stream_state_T;

struct vim_header {
  vimcrypt_version_t version;
  unsigned char salt[VIM_SALT_LEN];
  unsigned char seed[VIM_SEED_LEN];
  uint64_t opslimit;
  uint64_t memlimit;
  uint32_t alg;
};

static const struct {
  vimcrypt_version_t version;
  const char *name;
  const char *magic;
} methods[] = {
  {xchacha20, "xchacha20", "VimCrypt~04!"},
  {xchacha20v2, "xchacha20v2", "VimCrypt~05!"},
};
#define METHOD_COUNT (sizeof(methods) / sizeof(methods[0]))

int verbose = 0;

const char *
version_name(vimcrypt_version_t version)
{
  return methods[version - 1].name;
}

static void
put_le(unsigned char *p, uint64_t n, int len)
{
  for (int i = 0; i < len; i++)
    p[i] = (unsigned char)(n >> (8 * i));
}

static uint64_t
get_le(const unsigned char *p, int len)
{
  uint64_t n = 0;

  for (int i = 0; i < len; i++)
    n |= (uint64_t)p[i] << (8 * i);
  return n;
}

static int
at_eof(FILE *fp)
{
  int c = getc(fp);

  if (c == EOF)
    return 1;
  ungetc(c, fp);
  return 0;
}

static int
write_all(const void *buf, size_t len, FILE *out)
{
  if (fwrite(buf, 1, len, out) == len)
    return 0;
  perror("Error writing output");
  return -1;
}

static void
dump_hex(FILE *fp, const char *prefix, const unsigned char *buf, size_t len)
{
  fprintf(fp, "%s: ", prefix);
  for (size_t i = 0; i < len; i++)
    fprintf(fp, "%02X ", buf[i]);
  fprintf(fp, "\n");
}

static void
print_header(FILE *fp, const struct vim_header *h)
{
  // Only xchacha20v2 stores the parameters
  const char *note = h->version == xchacha20
                         ? " (default, not stored in the file)" : "";

  fprintf(fp, "Cryptmethod: %s\n", version_name(h->version));
  fprintf(fp, "OPSLIMIT: %llu%s\n", (unsigned long long)h->opslimit, note);
  fprintf(fp, "MEMLIMIT: %llu%s\n", (unsigned long long)h->memlimit, note);
  fprintf(fp, "ALG: %lu%s\n", (unsigned long)h->alg, note);
  dump_hex(fp, "SALT", h->salt, sizeof(h->salt));
  dump_hex(fp, "SEED", h->seed, sizeof(h->seed));
}

static void
set_default_params(struct vim_header *h)
{
  h->opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
  h->memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;
  h->alg = crypto_pwhash_ALG_DEFAULT;
}

static int
read_header(FILE *in, struct vim_header *h)
{
  unsigned char magic[VIM_MAGIC_LEN];
  unsigned char params[VIM_PARAM_LEN];
  size_t i;

  if (fread(magic, 1, sizeof(magic), in) != sizeof(magic)
      || memcmp(magic, "VimCrypt~", 9) != 0)
  {
    fprintf(stderr, "Not a Vim encrypted file\n");
    return -1;
  }
  for (i = 0; i < METHOD_COUNT; i++)
    if (memcmp(magic, methods[i].magic, VIM_MAGIC_LEN) == 0)
      break;
  if (i == METHOD_COUNT)
  {
    fprintf(stderr, "Unsupported cryptmethod, only xchacha20 and xchacha20v2 "
                    "can be decrypted\n");
    return -1;
  }
  h->version = methods[i].version;

  if (fread(h->salt, 1, sizeof(h->salt), in) != sizeof(h->salt)
      || fread(h->seed, 1, sizeof(h->seed), in) != sizeof(h->seed))
    goto truncated;

  set_default_params(h);
  if (h->version == xchacha20v2)
  {
    if (fread(params, 1, sizeof(params), in) != sizeof(params))
      goto truncated;
    h->opslimit = get_le(params, 8);
    h->memlimit = get_le(params + 8, 8);
    h->alg = (uint32_t)get_le(params + 16, 4);
  }
  return 0;

truncated:
  fprintf(stderr, "Incomplete Vim header\n");
  return -1;
}

static int
write_header(FILE *out, const struct vim_header *h)
{
  unsigned char params[VIM_PARAM_LEN];

  if (write_all(methods[h->version - 1].magic, VIM_MAGIC_LEN, out) != 0
      || write_all(h->salt, sizeof(h->salt), out) != 0
      || write_all(h->seed, sizeof(h->seed), out) != 0)
    return -1;
  if (h->version == xchacha20)
    return 0;

  put_le(params, h->opslimit, 8);
  put_le(params + 8, h->memlimit, 8);
  put_le(params + 16, h->alg, 4);
  return write_all(params, sizeof(params), out);
}

static int
derive_key(unsigned char dkey[KEY_LEN], const char *key,
           const struct vim_header *h)
{
  if (h->memlimit <= SIZE_MAX
      && crypto_pwhash(dkey, KEY_LEN, key, strlen(key), h->salt, h->opslimit,
                       (size_t)h->memlimit, (int)h->alg) == 0)
    return 0;
  fprintf(stderr, "Error deriving a key from the password "
                  "(invalid parameters or out of memory)\n");
  return -1;
}

int
vim_encrypt(FILE *in, FILE *out, const char *key, vimcrypt_version_t version,
            size_t block_size)
{
  struct vim_header h = {.version = version};
  unsigned char dkey[KEY_LEN];
  unsigned char stream_header[STREAM_HEADER_LEN];
  stream_state_T st;
  unsigned char *message = malloc(block_size);
  unsigned char *chunk = malloc(block_size + CHUNK_OVERHEAD);
  int last, final;
  int ret = -1;

  if (message == NULL || chunk == NULL)
  {
    fprintf(stderr, "Error allocating memory\n");
    goto done;
  }

  randombytes_buf(h.salt, sizeof(h.salt));
  randombytes_buf(h.seed, sizeof(h.seed));
  set_default_params(&h);
  if (verbose)
    print_header(stderr, &h);
  if (derive_key(dkey, key, &h) != 0)
    goto done;

  crypto_secretstream_xchacha20poly1305_init_push(&st, stream_header, dkey);
  if (write_header(out, &h) != 0
      || write_all(stream_header, sizeof(stream_header), out) != 0)
    goto done;

  do {
    size_t len = fread(message, 1, block_size, in);

    // TAG_FINAL on a full chunk makes Vim report E1201 in some cases, thus a
    // multiple of the block size needs special treatment:
    // - xchacha20v2: add an empty last chunk.
    // - xchacha20: Vim fails to read less than 20 bytes following the first
    //   chunk.  Do what Vim does: omit TAG_FINAL.
    last = len < block_size || (version == xchacha20 && at_eof(in));
    final = len < block_size;
    if (ferror(in))
    {
      perror("Error reading input");
      goto done;
    }
    crypto_secretstream_xchacha20poly1305_push(&st, chunk, NULL, message, len,
                                               NULL, 0, final ? TAG_FINAL : 0);
    if (write_all(chunk, len + CHUNK_OVERHEAD, out) != 0)
      goto done;
  } while (!last);
  ret = 0;

done:
  sodium_memzero(dkey, sizeof(dkey));
  sodium_memzero(&st, sizeof(st));
  if (message != NULL)
    sodium_memzero(message, block_size);
  free(message);
  free(chunk);
  return ret;
}

/*
 * Decrypt the chunk at the start of "buf", which holds "avail" bytes.
 * Returns the length of the chunk or zero when there is no valid one.
 *
 * Usually the length is "expected".  Otherwise try every possible length (see
 * vimcrypt.h).  That is safe: the chunk is authenticated, thus only the correct
 * length is accepted, and a failed attempt does not modify "st".
 */
static size_t
pull_chunk(stream_state_T *st, unsigned char *message, unsigned char *tag,
           const unsigned char *buf, size_t avail, size_t expected)
{
  size_t len = avail < expected ? avail : expected;
  size_t max = MAX_SEARCH_LEN + CHUNK_OVERHEAD;

  if (crypto_secretstream_xchacha20poly1305_pull(st, message, NULL, tag,
                                                 buf, len, NULL, 0) == 0)
    return len;

  if (max > avail)
    max = avail;
  for (len = CHUNK_OVERHEAD; len <= max; len++)
    if (crypto_secretstream_xchacha20poly1305_pull(st, message, NULL, tag,
                                                   buf, len, NULL, 0) == 0)
    {
      if (verbose)
        fprintf(stderr, "Found chunk with unusual size: %zu bytes\n",
                len - CHUNK_OVERHEAD);
      return len;
    }
  return 0;
}

static int
decrypt_chunks(FILE *in, FILE *out, stream_state_T *st, size_t block_size)
{
  size_t max_message = block_size > MAX_SEARCH_LEN ? block_size
                                                   : MAX_SEARCH_LEN;
  size_t buf_size = max_message + CHUNK_OVERHEAD;
  unsigned char *buf = malloc(buf_size);
  unsigned char *message = malloc(max_message);
  size_t avail = 0;
  unsigned char tag = 0;
  unsigned long count = 0;
  int ret = -1;

  if (buf == NULL || message == NULL)
  {
    fprintf(stderr, "Error allocating memory\n");
    goto done;
  }

  for (;;)
  {
    size_t len;

    avail += fread(buf + avail, 1, buf_size - avail, in);
    if (ferror(in))
    {
      perror("Error reading input");
      goto done;
    }
    if (avail == 0)
      break;

    if (count > 0 && tag == TAG_FINAL)
    {
      // With 'eof' set and 'nofixeol' Vim appends an unencrypted CTRL-Z.
      if (avail == 1 && buf[0] == 0x1a)
      {
        if (write_all(buf, 1, out) != 0)
          goto done;
        break;
      }
      // Early Vim versions wrote such files, continue like Vim does.
      fprintf(stderr, "Warning: premature end-of-stream marker, "
                      "continuing with the next chunk\n");
    }

    len = pull_chunk(st, message, &tag, buf, avail,
                     block_size + CHUNK_OVERHEAD);
    if (len == 0)
    {
      if (count == 0)
        fprintf(stderr, "Decryption failed: wrong key or corrupted file\n");
      else
        fprintf(stderr, "Decryption failed: corrupted or truncated data after "
                        "chunk %lu\n", count);
      goto done;
    }
    count++;
    if (write_all(message, len - CHUNK_OVERHEAD, out) != 0)
      goto done;
    avail -= len;
    memmove(buf, buf + len, avail);
  }

  if (count == 0)
  {
    fprintf(stderr, "Decryption failed: file is truncated\n");
    goto done;
  }
  if (tag != TAG_FINAL)
    // Cannot be an error, Vim does this for a multiple of 8192 bytes.
    fprintf(stderr, "Warning: no end-of-stream marker, "
                    "the file might have been truncated\n");
  if (verbose)
    fprintf(stderr, "Decrypted %lu chunks\n", count);
  ret = 0;

done:
  if (message != NULL)
    sodium_memzero(message, max_message);
  free(message);
  free(buf);
  return ret;
}

int
vim_info(FILE *in, FILE *out)
{
  struct vim_header h;

  if (read_header(in, &h) != 0)
    return -1;
  print_header(out, &h);
  return 0;
}

int
vim_decrypt(FILE *in, FILE *out, const char *key, size_t block_size)
{
  struct vim_header h;
  unsigned char dkey[KEY_LEN];
  unsigned char stream_header[STREAM_HEADER_LEN];
  stream_state_T st;
  int ret = -1;

  if (read_header(in, &h) != 0)
    return -1;
  if (verbose)
    print_header(stderr, &h);

  if (at_eof(in))
  {
    // Vim writes only the header for an empty buffer.
    fprintf(stderr, "Warning: file has no content, key was not verified\n");
    return 0;
  }
  if (fread(stream_header, 1, sizeof(stream_header), in)
      != sizeof(stream_header))
  {
    fprintf(stderr, "Incomplete sodium header\n");
    return -1;
  }
  if (verbose)
    dump_hex(stderr, "SOD_H", stream_header, sizeof(stream_header));

  if (derive_key(dkey, key, &h) == 0)
  {
    if (crypto_secretstream_xchacha20poly1305_init_pull(&st, stream_header,
                                                        dkey) != 0)
      fprintf(stderr, "Invalid sodium header\n");
    else
      ret = decrypt_chunks(in, out, &st, block_size);
  }
  sodium_memzero(dkey, sizeof(dkey));
  sodium_memzero(&st, sizeof(st));
  return ret;
}
