/*
  Include this first in each library source, before any system header.
  It turns on the libc buffer checks for an optimized compile that has no level
  yet. A compiler default (e.g. level 3 on Ubuntu) stays. A compile with no
  optimization gets no level, because glibc then prints a warning.
*/
#if !defined(_WIN32) && defined(__OPTIMIZE__) && !defined(_FORTIFY_SOURCE)
#define _FORTIFY_SOURCE 2
#endif
