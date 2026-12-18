/**
 * misc.c : miscellaneous :
 *		- dealing with errors in memory allocation
 *
 * Copyright (c) 2008 Jean-Pierre Andre
 *
 * This program/include file is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as published
 * by the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program/include file is distributed in the hope that it will be
 * useful, but WITHOUT ANY WARRANTY; without even the implied warranty
 * of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program (in the main directory of the NTFS-3G
 * distribution in the file COPYING); if not, write to the Free Software
 * Foundation,Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef HAVE_ERRNO_H
#include <errno.h>
#endif
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_SYS_RANDOM_H
#include <sys/random.h>
#endif
#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif

#include "types.h"
#include "misc.h"
#include "logging.h"

/**
 * ntfs_calloc
 * 
 * Return a pointer to the allocated memory or NULL if the request fails.
 */
void *ntfs_calloc(size_t size)
{
	void *p;
	
	p = calloc(1, size);
	if (!p)
		ntfs_log_perror("Failed to calloc %lld bytes", (long long)size);
	return p;
}

void *ntfs_malloc(size_t size)
{
	void *p;
	
	p = malloc(size);
	if (!p)
		ntfs_log_perror("Failed to malloc %lld bytes", (long long)size);
	return p;
}

void *ntfs_realloc(void *ptr, size_t size)
{
	void *p;

	p = realloc(ptr, size);
	if (!p)
		ntfs_log_perror("Failed to realloc %lld bytes",
				(long long)size);
	return p;
}

void ntfs_free(void *p)
{
	free(p);
}

void ntfs_srandom(void)
{
	/* The sources that are used are (in order):
	 * - srandomdev (BSD, macOS)
	 * - getrandom (Linux)
	 * - arc4random (BSD, macOS, recent Linux, ...)
	 * - clock_gettime (POSIX)
	 * - timespec_get (C11)
	 * - gettimeofday (old POSIX)
	 * - time (C90, only used when nothing else is available) */
#if defined(HAVE_SRANDOMDEV)
	srandomdev();
#else
	unsigned int seed = 0;

#if defined(HAVE_GETRANDOM)
	if (!seed) {
		if (getrandom(&seed, sizeof(seed), 0) < 0) {
			static BOOL emit_error = TRUE;
			if(emit_error && errno != ENOSYS) {
				emit_error = FALSE;
				ntfs_log_perror("Unable to use the getrandom "
					"source for seeding the random number "
					"generator");
			}
		}
	}
#endif /* defined(HAVE_GETRANDOM) */

#if defined(HAVE_ARC4RANDOM)
	if (!seed) {
		seed = (unsigned int) arc4random();
	}
#endif /* defined(HAVE_ARC4RANDOM) */

#if defined(HAVE_CLOCK_GETTIME)
	while (!seed) {
		struct timespec now = { 0, 0 };
		int i;

		if (clock_gettime(CLOCK_REALTIME, &now)) {
			break;
		}

		for (i = 0; i < sizeof(now.tv_sec); i += sizeof(unsigned int)) {
			seed ^= (unsigned int) (now.tv_sec >> (i * 8));
		}
		for (i = 0; i < sizeof(now.tv_nsec); i += sizeof(unsigned int))
		{
			seed ^= (unsigned int) (now.tv_nsec >> (i * 8));
		}

		break;
	}
#endif /* defined(HAVE_CLOCK_GETTIME) */

#if defined(HAVE_TIMESPEC_GET)
	while (!seed) {
		struct timespec now = { 0, 0 };
		int i;

		if (!timespec_get(&now, TIME_UTC)) {
			break;
		}

		for (i = 0; i < sizeof(now.tv_sec); i += sizeof(unsigned int)) {
			seed ^= (unsigned int) (now.tv_sec >> (i * 8));
		}
		for (i = 0; i < sizeof(now.tv_nsec); i += sizeof(unsigned int))
		{
			seed ^= (unsigned int) (now.tv_nsec >> (i * 8));
		}

		break;
	}
#endif /* defined(HAVE_TIMESPEC_GET) */

#if defined(HAVE_GETTIMEOFDAY)
	while (!seed) {
		struct timeval now = { 0, 0 };
		int i;

		if (gettimeofday(&now, (struct timezone*) NULL)) {
			break;
		}

		for (i = 0; i < sizeof(now.tv_sec); i += sizeof(unsigned int)) {
			seed ^= (unsigned int) (now.tv_sec >> (i * 8));
		}
		for (i = 0; i < sizeof(now.tv_usec); i += sizeof(unsigned int))
		{
			seed ^= (unsigned int) (now.tv_usec >> (i * 8));
		}

		break;
	}
#endif /* defined(HAVE_GETTIMEOFDAY) */

	if (!seed) {
		/* When all else fails, fall back to good old time(2). */
		seed = time(NULL);
	}

#if defined(HAVE_GETPID)
	/* Make sure that different seeds are used for parallel processes. */
	seed ^= (unsigned int) (getpid() << ((sizeof(unsigned int) * 8) / 2));
#endif /* defined(HAVE_GETPID) */

#if defined(HAVE_WINDOWS_H)
	srand(seed);
#else
	srandom(seed);
#endif /* defined(HAVE_WINDOWS_H) ... */
#endif /* defined(HAVE_SRANDOMDEV) ... */
}
