// Copyright 2009 Felix Domke <tmbinc@elitedvb.net>. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
//    1. Redistributions of source code must retain the above copyright notice, this list of
//       conditions and the following disclaimer.
//
//    2. Redistributions in binary form must reproduce the above copyright notice, this list
//       of conditions and the following disclaimer in the documentation and/or other materials
//       provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDER ``AS IS'' AND ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
// FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL <COPYRIGHT HOLDER> OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
// ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
// ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// The views and conclusions contained in the software and documentation are those of the
// authors and should not be interpreted as representing official policies, either expressed
// or implied, of the copyright holder.
//

#define _FILE_OFFSET_BITS 64
// SEEK_DATA/SEEK_HOLE are declared by glibc only when _GNU_SOURCE is defined
#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <getopt.h>
#include <ctype.h>
#include <stdarg.h>
#include <limits.h>
#include <stddef.h>

#define BGREP_VERSION "0.3"

#ifdef __linux__
#include <linux/fiemap.h>   /* struct fiemap */
#include <linux/fs.h>       /* defines FS_IOC_FIEMAP = _IOWR('f', 11, struct fiemap) */
#include <sys/ioctl.h>
#ifndef FS_IOC_FIEMAP
/* Older glibc (pre-2.36) used 'f', 9 in linux/fiemap.h; prefer the
 * kernel's own definition from linux/fs.h when available. */
#define FS_IOC_FIEMAP _IOWR('f', 11, struct fiemap)
#endif
#endif

// The Windows/DOS implementation of read(3) opens files in text mode by default,
// which means that an 0x1A byte is considered the end of the file unless a non-standard
// flag is used. Make sure it's defined even on real POSIX environments
#ifndef O_BINARY
#define O_BINARY 0
#endif

int bytes_before = 0, bytes_after = 0;
bool surround_match = false;
bool skip_holes = false;
char **original_argv;

void err(int eval, const char *msg, ...);
void die(const char *msg, ...);

void print_char(unsigned char c)
{
	if (isprint(c))
		putchar(c);
	else
		printf("\\x%02x", (int)c);
}

int ascii2hex(char c)
{
	if (c < '0')
		return -1;
	else if (c <= '9')
		return c - '0';
	else if (c < 'A')
		return -1;
	else if (c <= 'F')
		return c - 'A' + 10;
	else if (c < 'a')
		return -1;
	else if (c <= 'f')
		return c - 'a' + 10;
	else
		return -1;
}

/* TODO: this will not work with STDIN or pipes
 * 	 we have to maintain a window of the bytes before which I am too lazy to do
 * 	 right now.
 */
void dump_context(int fd, unsigned long long pos, int match_len)
{
	off_t save_pos = lseek(fd, 0, SEEK_CUR);

	if (save_pos == (off_t)-1)
	{
		perror("lseek");
		return; /* this one is not fatal*/
	}

	char buf[1024];
	// Ensure we don't attempt to dump from before the file for a context dump.
	int before = (pos < (unsigned long long)bytes_before) ? (int)pos : bytes_before;
	off_t start = pos - before;
	int bytes_to_read = before + bytes_after + (surround_match ? match_len : 0);

	if (lseek(fd, start, SEEK_SET) == (off_t)-1)
	{
		perror("lseek");
		return;
	}

	while (bytes_to_read > 0)
	{
		int read_chunk = bytes_to_read > (int)sizeof(buf) ? (int)sizeof(buf) : bytes_to_read;
		int bytes_read = read(fd, buf, read_chunk);

		if (bytes_read < 0)
		{
			perror("read");
			die("Error reading context");
		}
		if (bytes_read == 0)
			break; /* reached end of file before all context was read */

		char *buf_end = buf + bytes_read;
		char *p = buf;

		for (; p < buf_end; p++)
		{
			print_char(*p);
		}

		bytes_to_read -= bytes_read;
	}

	putchar('\n');

	if (lseek(fd, save_pos, SEEK_SET) == (off_t)-1)
	{
		perror("lseek");
		die("Could not restore the original file offset while printing context");
	}
}

// FIEMAP is the ioctl behind filefrag: unlike lseek(SEEK_HOLE), it is
// implemented by more filesystems (e.g. CIFS), so it serves as a fallback
// source of hole information on systems where llseek seeking is not supported.
#ifdef __linux__
typedef struct
{
	off_t *starts, *ends;
	size_t n, cap;
	off_t size;
} HoleMap;

#define FIEMAP_BATCH 1000 /* kernel caps a FIEMAP query to 1000 extents */
#define HOLEMAP_EXTENTS_MAX (1u << 20)

// builds a sorted list of data extents for the file, covering the file size
static bool build_holemap(int fd, HoleMap *m)
{
	struct stat st;

	memset(m, 0, sizeof(*m));
	if (fstat(fd, &st) != 0)
		return false;

	m->size = st.st_size;

	void *tmp = malloc(offsetof(struct fiemap, fm_extents) + FIEMAP_BATCH * sizeof(struct fiemap_extent));
	if (!tmp)
		return false;
	struct fiemap *fi = tmp;

	bool ok = false;
	unsigned long long q = 0;

	while (q < (unsigned long long)m->size)
	{
		unsigned long long remaining = (unsigned long long)m->size - q;

		fi->fm_start = q;
		fi->fm_length = remaining;
		fi->fm_flags = 0;
		fi->fm_mapped_extents = 0;
		fi->fm_extent_count = FIEMAP_BATCH;

		if (ioctl(fd, FS_IOC_FIEMAP, fi) != 0)
		{
			free(tmp);
			free(m->starts);
			free(m->ends);
			m->starts = m->ends = NULL;
			m->n = 0;
			return false;
		}

		size_t count = fi->fm_mapped_extents;
		bool done = false;

		for (size_t i = 0; i < count; i++)
		{
			struct fiemap_extent *e = fi->fm_extents + i;

			if (e->fe_flags & FIEMAP_EXTENT_LAST)
				done = true;
			if (e->fe_length == 0)
				continue;

			if (m->n >= HOLEMAP_EXTENTS_MAX)
			{
				// too many extents, give up on hole skipping
				free(tmp);
				free(m->starts);
				free(m->ends);
				m->starts = m->ends = NULL;
				m->n = 0;
				return false;
			}
			if (m->n == m->cap)
			{
				size_t ncap = m->cap ? m->cap * 2 : 1024;
				off_t *ns = realloc(m->starts, ncap * sizeof(off_t));
				if (!ns)
				{
					free(tmp);
					free(m->starts);
					free(m->ends);
					m->starts = m->ends = NULL;
					m->n = 0;
					return false;
				}
				off_t *ne = realloc(m->ends, ncap * sizeof(off_t));
				if (!ne)
				{
					free(ns);
					free(tmp);
					free(m->ends);
					m->starts = m->ends = NULL;
					m->n = 0;
					return false;
				}
				m->starts = ns;
				m->ends = ne;
				m->cap = ncap;
			}
			m->starts[m->n] = (off_t)e->fe_logical;
			m->ends[m->n] = (off_t)e->fe_logical + (off_t)e->fe_length;
			m->n++;
		}

		if (done)
			break;

		// advance to the end of the last returned extent, or to the end of
		// the queried range if it contained no extents (a pure hole)
		unsigned long long last = q + remaining;
		for (size_t i = count; i-- > 0;)
		{
			if (fi->fm_extents[i].fe_length == 0)
				continue;
			last = (unsigned long long)fi->fm_extents[i].fe_logical + fi->fm_extents[i].fe_length;
			break;
		}
		if (last <= q)
			break; /* no progress */
		q = last;
	}

	ok = true;
	free(tmp);
	return ok;
}

// lseek(SEEK_HOLE) equivalent: start of the hole at or after off
static off_t holemap_next_hole(const HoleMap *m, off_t off)
{
	if (off >= m->size)
		return m->size;

	// find the last extent with start <= off
	size_t lo = 0, hi = m->n;
	while (lo < hi)
	{
		size_t mid = (lo + hi + 1) >> 1;
		if (m->starts[mid - 1] <= off)
			lo = mid;
		else
			hi = mid - 1;
	}

	if (lo > 0 && m->ends[lo - 1] > off)
		return m->ends[lo - 1]; /* in data: hole starts at its end */
	if (lo < m->n)
		return (lo > 0) ? m->ends[lo - 1] : 0; /* in a hole: start of that hole */
	return m->size;
}

// lseek(SEEK_DATA) equivalent: start of the data region at or after off,
// or -1 with errno ENXIO if the rest of the file is one hole
static off_t holemap_next_data(const HoleMap *m, off_t off)
{
	if (off >= m->size)
	{
		errno = ENXIO;
		return (off_t)-1;
	}

	size_t lo = 0, hi = m->n;
	while (lo < hi)
	{
		size_t mid = (lo + hi + 1) >> 1;
		if (m->starts[mid - 1] <= off)
			lo = mid;
		else
			hi = mid - 1;
	}

	if (lo > 0 && m->ends[lo - 1] > off)
		return off; /* in data */
	if (lo < m->n)
		return m->starts[lo];
	errno = ENXIO;
	return (off_t)-1;
}
#endif

void searchfile(const char *filename, int fd, const unsigned char *value, const unsigned char *mask, int len)
{
	off_t offset = 0;

#ifdef __linux__
	HoleMap hmap = {0};
	bool use_map = false, tried_fiemap = false;
#endif

	// use a search buffer which is at least the next power of two after len
	// and on a 16-byte boundary
	size_t bufsize = 1024 * 1024;
	while (bufsize <= (size_t)len || (bufsize & 0xF) != 0)
		bufsize <<= 1;
	unsigned char *buf = calloc(bufsize, 1);

	if (!buf)
	{
		die("error allocating search buffer!");
	}

	len--;

	while (1)
	{
		int r;
		size_t toread = bufsize - len;

		// skip over holes (unallocated file regions read as zeros)
		// note: matches that start or end inside a hole are not found
		if (skip_holes)
		{
			off_t hole;

#ifdef __linux__
			if (use_map)
				hole = holemap_next_hole(&hmap, offset);
			else
#endif
				hole = lseek(fd, offset, SEEK_HOLE);

			if (hole == (off_t)-1)
			{
#ifdef __linux__
				// SEEK_HOLE not supported by this filesystem (e.g. CIFS): try
				// to build an extent map from the FIEMAP ioctl once
				if (!tried_fiemap)
				{
					tried_fiemap = true;
					if (build_holemap(fd, &hmap))
						use_map = true;
				}
				if (use_map)
					hole = holemap_next_hole(&hmap, offset);
#endif
			}

			if (hole == (off_t)-1)
			{
				// seeking unsupported, fall back to plain reads
				lseek(fd, offset, SEEK_SET);
				skip_holes = false;
			} else if (hole > offset)
			{
				// lseek() left the file position at the start of the hole
				lseek(fd, offset, SEEK_SET);
				if (hole - offset < (off_t)toread)
				{
					// stop reading at the start of the hole
					toread = (size_t)(hole - offset);
				}
			} else if (hole <= offset)
			{
				off_t data;

#ifdef __linux__
				if (use_map)
					data = holemap_next_data(&hmap, offset);
				else
#endif
					data = lseek(fd, offset, SEEK_DATA);
				int lerr = errno;

				if (data == (off_t)-1)
				{
					lseek(fd, offset, SEEK_SET);
					// lseek() reports the rest of the file as one hole with
					// errno == 0 (POSIX) or ENXIO (Linux)
					if (lerr == 0 || lerr == ENXIO)
						break;
					skip_holes = false;
				} else
				{
					if (data - offset >= (off_t)len)
						memset(buf, 0, (size_t)len);
					lseek(fd, data, SEEK_SET);
					offset = data; /* the file offset is already at data */
				}
			}
		}

		r = read(fd, buf + len, toread);

		if (r < 0)
		{
			perror("read");
			break;
		} else if (!r)
			break;

		int o, i;
		// Ensure to match only in actually read data.
		int start = offset < (off_t)len ? (int)((off_t)len - offset) : 0;
		for (o = start; o < r; ++o)
		{
			for (i = 0; i <= len; ++i)
				if ((buf[o + i] & mask[i]) != value[i])
					break;

			if (i > len)
			{
				unsigned long long pos = (unsigned long long)(offset + o - len);
				printf("%s: %08llx\n", filename, pos);
				if (bytes_before || bytes_after)
					dump_context(fd, pos, len + 1);
			}
		}

		offset += r;

		memmove(buf, buf + r, len);
	}

	free(buf);
#ifdef __linux__
	free(hmap.starts);
	free(hmap.ends);
#endif
}

typedef struct Options
{
	char *pattern_path;
	char *mask_path;
	bool recurse;
} Options;

void recurse(const char *path, const unsigned char *value, const unsigned char *mask, int len, const Options *options)
{
	struct stat s;
	if (stat(path, &s))
	{
		perror("stat");
		return;
	}
	if (!options->recurse && S_ISDIR(s.st_mode))
	{
		errno = EISDIR;
		err(1, "%s", path);
	}
	if (!S_ISDIR(s.st_mode))
	{
		int fd = open(path, O_RDONLY | O_BINARY);
		if (fd < 0)
			perror(path);
		else
		{
			searchfile(path, fd, value, mask, len);
			close(fd);
		}
		return;
	}

	DIR *dir = opendir(path);
	if (!dir)
	{
		perror(path);
		exit(3);
	}

	struct dirent *d;
	while ((d = readdir(dir)))
	{
		if (!(strcmp(d->d_name, ".") && strcmp(d->d_name, "..")))
			continue;
		char newpath[strlen(path) + 1 + strlen(d->d_name) + 1];
		strcpy(newpath, path);
		strcat(newpath, "/");
		strcat(newpath, d->d_name);
		recurse(newpath, value, mask, len, options);
	}

	closedir(dir);
}

void err(int eval, const char *msg, ...)
{
	va_list ap;
	va_start(ap, msg);
	int serrno = errno;
	fprintf(stderr, "%s: ", "bgrep");
	if (msg != NULL)
	{
		vfprintf(stderr, msg, ap);
		fprintf(stderr, ": ");
	}
	fprintf(stderr, "%s\n", strerror(serrno));
	va_end(ap);
	exit(eval);
}

void die(const char *msg, ...)
{
	va_list ap;
	va_start(ap, msg);
	vfprintf(stderr, msg, ap);
	fprintf(stderr, "\n");
	va_end(ap);
	exit(1);
}

void usage()
{
	fprintf(stderr, "bgrep version: %s\n", BGREP_VERSION);
	fprintf(stderr, "usage:\n");
	fprintf(stderr, "	%s [-r] [-S] [-B bytes] [-A bytes] [-C bytes] <hex> [<path> [...]]\n", *original_argv);
	fprintf(stderr, "	%s [-r] [-S] -f <pattern> [-m <mask>] [<path> [...]]\n", *original_argv);
	exit(1);
}

void parse_opts(int argc, char **argv, Options *options)
{
	int c;

	while ((c = getopt(argc, argv, "A:B:C:Sf:m:r")) != -1)
	{
		switch (c)
		{
			case 'A':
				bytes_after = atoi(optarg);
				break;
			case 'B':
				bytes_before = atoi(optarg);
				break;
			case 'C':
				bytes_before = bytes_after = atoi(optarg);
				surround_match = true;
				break;
			case 'S':
				skip_holes = true;
				break;
			case 'f':
				options->pattern_path = optarg;
				break;
			case 'm':
				options->mask_path = optarg;
				break;
			case 'r':
				options->recurse = true;
				break;
			default:
				usage();
		}
	}

	if (bytes_before < 0)
		die("Invalid value %d for bytes before", bytes_before);
	if (bytes_after < 0)
		die("Invalid value %d for bytes after", bytes_after);
}

int main(int argc, char **argv)
{
	Options options = {0};
	unsigned char *value, *mask;
	int len = 0;

	original_argv = argv;

	parse_opts(argc, argv, &options);
	argv += optind; /* advance the pointer to the first non-opt arg */
	argc -= optind;

	if (options.pattern_path)
	{
		struct stat st;
		if (stat(options.pattern_path, &st))
		{
			perror(options.pattern_path);
			exit(3);
		}
		if (st.st_size <= 0)
			die("invalid/empty search string");
		if (st.st_size > (off_t)INT_MAX)
			die("pattern too large (%lld bytes)", (long long)st.st_size);
		size_t maxlen = st.st_size;
		value = malloc(maxlen);
		mask = malloc(maxlen);

		if (!value || !mask)
		{
			die("error allocating memory for search string!\n");
		}

		FILE *f = fopen(options.pattern_path, "r");
		if (!f)
		{
			perror(options.pattern_path);
			exit(3);
		}

		size_t nread = 0;
		while (nread < maxlen)
		{
			size_t n = fread(value + nread, 1, maxlen - nread, f);
			nread += n;
			if (n == 0)
			{
				if (ferror(f))
					perror(options.pattern_path);
				else
					fprintf(stderr, "%s: unexpected end of file\n", options.pattern_path);
				exit(3);
			}
		}
		fclose(f);
		len = maxlen;

		if (!options.mask_path)
		{
			memset(mask, 0xFF, len);
		} else
		{
			if (stat(options.mask_path, &st))
			{
				perror(options.mask_path);
				exit(3);
			}

			if (st.st_size != (off_t)len)
			{
				fprintf(stderr,
						"Mask (%lld bytes) must be the same size as pattern (%d bytes)\n",
						(long long)st.st_size,
						len);
				exit(3);
			}

			f = fopen(options.mask_path, "r");
			if (!f)
			{
				perror(options.mask_path);
				exit(3);
			}
			nread = 0;

			while (nread < maxlen)
			{
				size_t n = fread(mask + nread, 1, maxlen - nread, f);
				nread += n;
				if (n == 0)
				{
					if (ferror(f))
						perror(options.mask_path);
					else
						fprintf(stderr, "%s: unexpected end of file\n", options.mask_path);
					exit(3);
				}
			}
			fclose(f);

			// pre-mask the pattern
			for (int i = 0; i < len; i++)
				value[i] &= mask[i];
		}
	} else if (argc == 0)
	{
		// a pattern is required.
		usage();
	} else
	{
		char *h = *argv++;
		argc--;
		enum
		{
			MODE_HEX,
			MODE_TXT,
			MODE_TXT_ESC
		} parse_mode = MODE_HEX;

		// Limit the search string dynamically based on the input string.
		// The contents of value/mask may end up much shorter than argv[1],
		// but should never be longer.
		size_t maxlen = strlen(h);
		value = malloc(maxlen);
		mask = malloc(maxlen);

		if (!value || !mask)
		{
			die("error allocating memory for search string!\n");
		}

		while (*h && (parse_mode != MODE_HEX || h[1]) && (size_t)len < maxlen)
		{
			int on_quote = (h[0] == '"');
			int on_esc = (h[0] == '\\');

			switch (parse_mode)
			{
				case MODE_HEX:
					if (on_quote)
					{
						parse_mode = MODE_TXT;
						h++;
						continue; /* works under switch - will continue the loop*/
					}
					break; /* this one is for switch */
				case MODE_TXT:
					if (on_quote)
					{
						parse_mode = MODE_HEX;
						h++;
						continue;
					}

					if (on_esc)
					{
						parse_mode = MODE_TXT_ESC;
						h++;
						continue;
					}

					value[len] = h[0];
					mask[len++] = 0xff;
					h++;
					continue;

				case MODE_TXT_ESC:
					value[len] = h[0];
					mask[len++] = 0xff;
					parse_mode = MODE_TXT;
					h++;
					continue;
			}
			//
			if (h[0] == '?' && h[1] == '?')
			{
				value[len] = mask[len] = 0;
				len++;
				h += 2;
			} else if (h[0] == ' ')
			{
				h++;
			} else
			{
				int v0 = ascii2hex(*h++);
				int v1 = ascii2hex(*h++);

				if ((v0 == -1) || (v1 == -1))
				{
					fprintf(stderr, "invalid hex string!\n");
					free(value);
					free(mask);
					return 2;
				}
				value[len] = (v0 << 4) | v1;
				mask[len++] = 0xFF;
			}
		}

		if (!len || *h)
		{
			fprintf(stderr, "invalid/empty search string\n");
			free(value);
			free(mask);
			return 2;
		}
	}

	if (argc == 0)
		searchfile("stdin", 0, value, mask, len);
	else
	{
		for (int i = 0; i < argc; i++)
			recurse(*argv++, value, mask, len, &options);
	}

	free(value);
	free(mask);
	return 0;
}
