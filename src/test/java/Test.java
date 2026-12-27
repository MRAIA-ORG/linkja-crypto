import org.linkja.crypto.Library;
import org.linkja.crypto.AesResult;
import org.linkja.crypto.RsaResult;
import java.util.Arrays;
import java.nio.file.Files;
import java.nio.file.Paths;

public class Test {
    public static byte[] readFile(String fileName) {
        try {
            byte[] bytes = Files.readAllBytes(Paths.get(fileName));
            return bytes;
        }
        catch (java.io.IOException exc) {
            exc.printStackTrace();
        }
        return null;
    }

    private static boolean check(String name, Object expected, Object actual) {
        if (java.util.Objects.equals(expected, actual)) {
            System.out.println("OK - " + name);
            return true;
        }
        System.out.printf("**ERROR : %s returned %s, expected %s\r\n", name, actual, expected);
        return false;
    }

    // A null argument must give a safe answer and leave the JVM running.
    private static boolean checkNullArguments() {
        byte[] bytes = new byte[32];
        boolean ok = check("hash (null input)", "", Library.hash(null));

        ok &= check("createSecureHash (null input)", "", Library.createSecureHash(null, bytes, "1001", "token"));
        ok &= check("createSecureHash (null session key)", "", Library.createSecureHash("linkja", null, "1001", "token"));
        ok &= check("createSecureHash (null row ID)", "", Library.createSecureHash("linkja", bytes, null, "token"));
        ok &= check("createSecureHash (null token ID)", "", Library.createSecureHash("linkja", bytes, "1001", null));

        String hex = Library.hash("linkja");
        ok &= check("revertSecureHash (null session key)", "", Library.revertSecureHash(hex, null, "1001", "token"));
        ok &= check("revertSecureHash (null row ID)", "", Library.revertSecureHash(hex, bytes, null, "token"));
        ok &= check("revertSecureHash (null token ID)", "", Library.revertSecureHash(hex, bytes, "1001", null));
        try {
            Library.revertSecureHash(null, bytes, "1001", "token");
            ok &= check("revertSecureHash (null input)", "IllegalArgumentException", "a return");
        }
        catch (IllegalArgumentException exc) {
            System.out.println("OK - revertSecureHash (null input)");
        }

        // The other arguments are valid, so each call reaches the null one.
        byte[] iv = new byte[12];
        for (int missing = 0; missing < 4; missing++) {
            byte[][] a = { bytes, bytes, bytes, iv };
            a[missing] = null;
            ok &= check("aesEncrypt (null argument " + missing + ")", null, Library.aesEncrypt(a[0], a[1], a[2], a[3]));
        }
        for (int missing = 0; missing < 5; missing++) {
            byte[][] a = { bytes, bytes, bytes, iv, new byte[16] };
            a[missing] = null;
            ok &= check("aesDecrypt (null argument " + missing + ")", null, Library.aesDecrypt(a[0], a[1], a[2], a[3], a[4]));
        }
        for (int missing = 0; missing < 2; missing++) {
            byte[][] a = { bytes, bytes };
            a[missing] = null;
            ok &= check("rsaEncrypt (null argument " + missing + ")", null, Library.rsaEncrypt(a[0], a[1]));
            ok &= check("rsaDecrypt (null argument " + missing + ")", null, Library.rsaDecrypt(a[0], a[1]));
        }
        return ok;
    }

  // A very basic tester for linkja-crypto integration tests
  public static void main(String[] args) {
    final String HEX64 = "^[0-9a-f]{64}$";
    boolean passed = true;
    Library library = new Library();
    System.out.printf("Library signature: %s\r\n", library.getLibrarySignature());

    // HASH
    String input = "linkja";
    String hash = library.hash(input);
    if (hash != null && hash.equals("af9a61307755e0530561406b5b780c5777e82d8208ff55aa241d34ded49858d8")) {
      System.out.println("OK - hash");
    }
    else {
      System.out.printf("**ERROR : unexpected results from hash: %s\r\n", hash);
      passed = false;
    }

    // GENERATETOKEN
    final int TOKEN_LEN = 32;
    String token1 = library.generateToken(TOKEN_LEN);
    String token2 = library.generateToken(TOKEN_LEN);
    if (token1 == null || token1.length() != TOKEN_LEN*2) { // Remember 2 chars for 1 byte in response
      System.out.printf("**ERROR : generateToken did not return a %d character string for the first %d byte value\r\n", (TOKEN_LEN*2), TOKEN_LEN);
      passed = false;
    }
    else if (token2 == null || token2.length() != TOKEN_LEN*2) { // Remember 2 chars for 1 byte in response
      System.out.printf("**ERROR : generateToken did not return a %d character string for the second %d byte value\r\n", (TOKEN_LEN*2), TOKEN_LEN);
      passed = false;
    }
    else if (token1.equals(token2)) {
      System.out.println("**ERROR : generateToken returned the same key twice");
      passed = false;
    }
    else {
      System.out.println("OK - generateToken");
    }

    // GENERATEKEY
    final int KEY_LEN = 64;
    byte[] key1 = library.generateKey(KEY_LEN);
    byte[] key2 = library.generateKey(KEY_LEN);
    if (key1 == null || key1.length != KEY_LEN) {
      System.out.printf("**ERROR : generateKey did not return a %d byte value for the first key\r\n", KEY_LEN);
      passed = false;
    }
    else if (key2 == null || key2.length != KEY_LEN) {
      System.out.printf("**ERROR : generateKey did not return a %d byte value for the second key\r\n", KEY_LEN);
      passed = false;
    }
    else if (Arrays.equals(key1, key2)) {
      System.out.println("**ERROR : generateKey returned the same key twice");
      passed = false;
    }
    else {
      System.out.println("OK - generateKey");
    }

    // CREATESECUREHASH
    final byte[] TEST_SESSION_KEY = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x04, 0x03, 0x02, 0x01 };
    final byte[] TEST_ALTERNATE_SESSION_KEY = { 0x02, 0x02, 0x03, 0x04, 0x05, 0x04, 0x03, 0x02, 0x01 };
    final String TEST_TOKEN_STRING = "8ba490e699fc3d12db277445def2cae8ecd3f23c04c3344b63781bf9e5804f22";
    final String ROW_ID = "1001";
    final String TOKEN_ID = "testToken1";
    String secureHash = library.createSecureHash(TEST_TOKEN_STRING, TEST_SESSION_KEY, ROW_ID, TOKEN_ID);
    if (secureHash == null || !secureHash.matches(HEX64)) {
      System.out.printf("**ERROR : createSecureHash returned invalid hash: %s\r\n", secureHash);
      passed = false;
    }
    else {
      System.out.println("OK - createSecureHash");
    }

    // The secure hash should replicate with the same input
    String secureHash2 = library.createSecureHash(TEST_TOKEN_STRING, TEST_SESSION_KEY, ROW_ID, TOKEN_ID);
    if (secureHash == null || !secureHash.equals(secureHash2)) {
      System.out.println("**ERROR : createSecureHash returned a different string with the same input");
      passed = false;
    }
    else {
      System.out.println("OK - createSecureHash (replicate)");
    }

    // The secure hash should produce a different hash with a different session key
    String secureHash3 = library.createSecureHash(TEST_TOKEN_STRING, TEST_ALTERNATE_SESSION_KEY, ROW_ID, TOKEN_ID);
    if (secureHash3 == null || !secureHash3.matches(HEX64) || secureHash3.equals(secureHash)) {
      System.out.println("**ERROR : createSecureHash returned invalid or identical string given different session keys");
      passed = false;
    }
    else {
      System.out.println("OK - createSecureHash (session key)");
    }

    // REVERTSECUREHASH
    if (secureHash == null || !secureHash.matches(HEX64)) {
      System.out.println("**ERROR : skipping revertSecureHash because createSecureHash failed");
      passed = false;
    }
    else {
      String originalHash = library.revertSecureHash(secureHash, TEST_SESSION_KEY, ROW_ID, TOKEN_ID);
      // Reverting the secure hash should NOT produce the original input.  It should be different because the
      // crypto library has introduced a shared secret to mask the original input from the matcher.
      if (originalHash != null && originalHash.matches(HEX64) && !originalHash.equals(library.hash(TEST_TOKEN_STRING))) {
        System.out.println("OK - revertSecureHash");
      }
      else {
        System.out.printf("**ERROR : Hash did not revert properly.  Received %s\r\n", originalHash);
        passed = false;
      }
    }

    // AESENCRYPT
    String toEncrypt = "Q/P1p5MxhzSD2AmyFLiufXvEICN49gAxM2dAGVzK//c=,JJxoVizrAxGs1kRyGoMGGvvw1C+e9xKJTI2rwj8Dmxw=,0iBtATEM/0RDCNYRfb8YFNmsEd8cQKcR5txG2bj8YMU=,XGCnzvIQBtQTrWW1Svs1IArkFBPfv/g4ulXgzb6uuP0=,j6wgTfEuUx6whub452yYu2c93PNC8Ms92c49H3vMWQk=";
    String aad = "Project12345";
    byte[] key = library.generateKey(32);
    byte[] iv = library.generateIV(12);
    AesResult encryptResult = library.aesEncrypt(toEncrypt.getBytes(), aad.getBytes(), key, iv);
    if (encryptResult == null || encryptResult.data == null || encryptResult.tag == null) {
      System.out.println("**ERROR : aesEncrypt did not return a result");
      passed = false;
    }
    else {
      System.out.println("OK - aesEncrypt");
      // AESDECRYPT
      AesResult decryptResult = library.aesDecrypt(encryptResult.data, aad.getBytes(), key, iv, encryptResult.tag);
      if (decryptResult == null) {
        System.out.println("**ERROR : aesDecrypt did not return a result");
        passed = false;
      }
      else if (!Arrays.equals(toEncrypt.getBytes(), decryptResult.data)) {
        System.out.println("**ERROR : aesDecrypt returned an invalid result");
        passed = false;
      }
      else {
        System.out.println("OK - aesDecrypt");
      }
    }

    // RSAENCRYPT (null input)
    if (library.rsaEncrypt(null, null) == null) {
      System.out.println("OK - rsaEncrypt (null input)");
    }
    else {
      System.out.println("**ERROR : rsaEncrypt with null input should return null");
      passed = false;
    }

    // RSAENCRYPT
    toEncrypt = "12345678901234567890abcdefg";
    key = readFile("src/test/c/public-test.key");
    RsaResult rsaEncryptResult = library.rsaEncrypt(toEncrypt.getBytes(), key);
    if (rsaEncryptResult == null || rsaEncryptResult.data == null || rsaEncryptResult.length <= 0) {
      System.out.println("**ERROR : rsaEncrypt did not return a result");
      passed = false;
    }
    else {
      System.out.println("OK - rsaEncrypt");
      // RSADECRYPT
      key = readFile("src/test/c/private-test.key");
      RsaResult rsaDecryptResult = library.rsaDecrypt(rsaEncryptResult.data, key);
      if (rsaDecryptResult == null) {
        System.out.println("**ERROR : rsaDecrypt did not return a result");
        passed = false;
      }
      else if (!Arrays.equals(toEncrypt.getBytes(), rsaDecryptResult.data)) {
        System.out.println("**ERROR : rsaDecrypt returned an invalid result");
        passed = false;
      }
      else {
        System.out.println("OK - rsaDecrypt");
      }
    }

    passed &= checkNullArguments();

    if (!passed) {
      System.exit(1);
    }
  }
}
