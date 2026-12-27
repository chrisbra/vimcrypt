/*
 * Command line interface: argument parsing, asking for the key, opening files.
 * The actual work is done in crypt.c
 */
#include "vimcrypt.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
# include <fcntl.h>
# include <io.h>
# include <windows.h>
#else
# include <termios.h>
# include <unistd.h>
#endif

#define MAX_KEY_LEN 1024
#define SUFFIX ".enc"

enum {
  EXIT_USAGE = 2
};

typedef enum {
  ACTION_NONE,
  ACTION_ENCRYPT,
  ACTION_DECRYPT,
  ACTION_INFO
} action_T;

struct options {
  action_T action;
  const char *file;
  vimcrypt_version_t version;
  size_t block_size;
};

static void
print_help(FILE *fp)
{
  fprintf(fp,
    "\nvimcrypt\n"
    "========\n"
    "De- and Encrypting Vim Sodium encrypted files\n"
    "vimcrypt [-v] [-V <version>] [-b <blocksize>] encrypt|decrypt|info file\n"
    "\n"
    "vimcrypt encrypt file:      encrypt file, writes file" SUFFIX "\n"
    "vimcrypt decrypt file.enc:  decrypt file.enc to standard output\n"
    "vimcrypt info file.enc:     show the encryption parameters of file.enc,\n"
    "                            does not need the key\n"
    "-h:  print this help\n"
    "-v:  verbose mode\n"
    "-b <blocksize>:  use custom <blocksize> (default: %d)\n"
    "-V <version>:  encrypt using version 1 (xchacha20) or\n"
    "               version 2 (xchacha20v2, default)\n"
    "\n", DEFAULT_BLOCK_SIZE);
}

/*
 * Parse a number between 1 and "max".  Returns zero if invalid.
 */
static unsigned long
parse_number(const char *arg, unsigned long max)
{
  char *end;
  unsigned long n;

  if (arg == NULL || *arg < '0' || *arg > '9')
    return 0;
  n = strtoul(arg, &end, 10);
  return *end == '\0' && n <= max ? n : 0;
}

static int
parse_args(int argc, char **argv, struct options *opt)
{
  for (int i = 1; i < argc; i++)
  {
    const char *arg = argv[i];

    if (opt->action != ACTION_NONE && opt->file == NULL && arg[0] != '-')
      opt->file = arg;
    else if (strcmp(arg, "-h") == 0)
    {
      print_help(stdout);
      exit(EXIT_SUCCESS);
    }
    else if (strcmp(arg, "-v") == 0)
      verbose = 1;
    else if (strcmp(arg, "-b") == 0)
    {
      // argv[argc] is NULL
      opt->block_size = parse_number(argv[++i], MAX_BLOCK_SIZE);
      if (opt->block_size == 0)
      {
        fprintf(stderr, "Invalid block size\n");
        return -1;
      }
    }
    else if (strcmp(arg, "-V") == 0)
    {
      unsigned long n = parse_number(argv[++i], xchacha20v2);

      if (n == 0)
      {
        fprintf(stderr, "Unknown cryptmethod version, use 1 or 2\n");
        return -1;
      }
      opt->version = (vimcrypt_version_t)n;
    }
    else if (opt->action == ACTION_NONE && strcmp(arg, "encrypt") == 0)
      opt->action = ACTION_ENCRYPT;
    else if (opt->action == ACTION_NONE && strcmp(arg, "decrypt") == 0)
      opt->action = ACTION_DECRYPT;
    else if (opt->action == ACTION_NONE && strcmp(arg, "info") == 0)
      opt->action = ACTION_INFO;
    else
    {
      fprintf(stderr, "Unexpected argument: %s\n", arg);
      return -1;
    }
  }
  if (opt->file == NULL)
  {
    print_help(stderr);
    return -1;
  }
  return 0;
}

/*
 * Read a line from stdin into "buf", without showing it on a terminal.
 */
static char *
read_line_hidden(char *buf, int size)
{
  char *ret;
#ifdef _WIN32
  HANDLE console = GetStdHandle(STD_INPUT_HANDLE);
  DWORD saved;
  int is_tty = GetConsoleMode(console, &saved);

  if (is_tty)
    SetConsoleMode(console, saved & ~(DWORD)ENABLE_ECHO_INPUT);
#else
  struct termios saved, hidden;
  int is_tty = tcgetattr(STDIN_FILENO, &saved) == 0;

  if (is_tty)
  {
    hidden = saved;
    hidden.c_lflag &= ~(tcflag_t)ECHO;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden);
  }
#endif

  ret = fgets(buf, size, stdin);

  if (is_tty)
  {
#ifdef _WIN32
    SetConsoleMode(console, saved);
#else
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
#endif
    fprintf(stderr, "\n");
  }
  return ret;
}

static int
get_key(char *key, int size)
{
  size_t len;

  fprintf(stderr, "Enter Key: ");
  fflush(stderr);
  if (read_line_hidden(key, size) == NULL)
  {
    fprintf(stderr, "No key given\n");
    return -1;
  }
  len = strcspn(key, "\r\n");
  if (key[len] == '\0' && len == (size_t)size - 1)
  {
    fprintf(stderr, "Key too long\n");
    return -1;
  }
  key[len] = '\0';
  if (len == 0)
  {
    fprintf(stderr, "Key must not be empty\n");
    return -1;
  }
  return 0;
}

static int
encrypt_file(FILE *in, const struct options *opt, const char *key)
{
  size_t size = strlen(opt->file) + sizeof(SUFFIX);
  char *target = malloc(size);
  FILE *out;
  int ret;

  if (target == NULL)
  {
    fprintf(stderr, "Error allocating memory\n");
    return -1;
  }
  snprintf(target, size, "%s%s", opt->file, SUFFIX);

  if ((out = fopen(target, "wb")) == NULL)
  {
    perror(target);
    free(target);
    return -1;
  }
  ret = vim_encrypt(in, out, key, opt->version, opt->block_size);
  if (fclose(out) != 0 && ret == 0)
  {
    perror(target);
    ret = -1;
  }
  if (ret != 0)
    fprintf(stderr, "Encryption failed, \"%s\" is incomplete\n", target);
  free(target);
  return ret;
}

static int
decrypt_file(FILE *in, const struct options *opt, const char *key)
{
  int ret;

#ifdef _WIN32
  _setmode(_fileno(stdout), _O_BINARY);
#endif
  fprintf(stderr, "====[START DECRYPTED]====\n");
  ret = vim_decrypt(in, stdout, key, opt->block_size);
  if (fflush(stdout) != 0 && ret == 0)
  {
    perror("Error writing output");
    ret = -1;
  }
  fprintf(stderr, "====[ END  DECRYPTED]====\n");
  return ret;
}

static int
info_file(FILE *in)
{
  int ret = vim_info(in, stdout);

  if (fflush(stdout) != 0 && ret == 0)
  {
    perror("Error writing output");
    ret = -1;
  }
  return ret;
}

int
main(int argc, char **argv)
{
  struct options opt = {ACTION_NONE, NULL, xchacha20v2, DEFAULT_BLOCK_SIZE};
  char key[MAX_KEY_LEN + 2]; // newline + NUL
  FILE *in;
  int ret = -1;

  if (parse_args(argc, argv, &opt) != 0)
    return EXIT_USAGE;
  if (sodium_init() < 0)
  {
    fprintf(stderr, "Error initializing the sodium library!\n");
    return EXIT_FAILURE;
  }
  if ((in = fopen(opt.file, "rb")) == NULL)
  {
    perror(opt.file);
    return EXIT_FAILURE;
  }

  if (opt.action == ACTION_INFO)
    ret = info_file(in);
  else if (get_key(key, sizeof(key)) == 0)
    ret = opt.action == ACTION_ENCRYPT ? encrypt_file(in, &opt, key)
                                       : decrypt_file(in, &opt, key);
  sodium_memzero(key, sizeof(key));
  fclose(in);
  return ret == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
