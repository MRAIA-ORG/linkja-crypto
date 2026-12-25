/*
  Test only. src/CMakeLists.txt compiles linkja-crypto.c for the library
  linkjacrypto-failrand with RAND_bytes and RAND_priv_bytes renamed to fail_rand,
  so that each random number call in that library fails.
*/
int fail_rand(unsigned char *buf, int num)
{
  (void)buf;
  (void)num;
  return 0;
}
