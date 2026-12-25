import java.util.function.Supplier;
import org.linkja.crypto.Library;

// With the argument "fail", run against linkjacrypto-failrand (target-failrand),
// where each random number call fails. Each call must throw a RuntimeException
// that names it. With no argument, each call must return the correct length.
public class FailedRandomTest {
  private static boolean fail;
  private static boolean passed = true;

  public static void main(String[] args) {
    fail = args.length > 0 && args[0].equals("fail");
    // A token is returned as hex, so it has two characters for each byte.
    check("generateToken", "RAND_priv_bytes", 32, () -> Library.generateToken(16).length());
    check("generateKey", "RAND_bytes", 32, () -> Library.generateKey(32).length);
    check("generateIV", "RAND_bytes", 12, () -> Library.generateIV(12).length);
    if (!passed) {
      System.exit(1);
    }
  }

  private static void check(String name, String randomCall, int length, Supplier<Integer> call) {
    try {
      int actual = call.get();
      if (!fail && actual == length) {
        System.out.println("OK - " + name + " returns a value of length " + actual);
        return;
      }
      System.out.println("**ERROR : " + name + " returned a value of length " + actual
          + (fail ? " with no exception" : ", expected " + length));
    }
    catch (RuntimeException exc) {
      String message = String.valueOf(exc.getMessage());
      if (fail && exc.getClass() == RuntimeException.class
          && message.contains(name) && message.contains(randomCall)) {
        System.out.println("OK - " + name + " throws: " + message);
        return;
      }
      System.out.println("**ERROR : " + name + " threw " + exc);
    }
    passed = false;
  }
}
