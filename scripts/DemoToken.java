import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

class DemoToken {
    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("key")) {
            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            System.out.println(Base64.getEncoder().encodeToString(key));
            return;
        }
        if (args.length != 1 || !(args[0].equals("read") || args[0].equals("write"))) {
            throw new IllegalArgumentException("Specify key, read, or write");
        }
        String key = System.getenv("AUDIT_JWT_KEY");
        if (key == null) {
            throw new IllegalArgumentException("Set AUDIT_JWT_KEY before generating a token");
        }

        String subject = args[0].equals("read") ? "demo-auditor" : "demo-reporter";
        String claims = """
                {"tenantId":"demo","sub":"%s","scope":"audit:%s","exp":%d}
                """.formatted(subject, args[0], Instant.now().plusSeconds(3600).getEpochSecond());
        String unsigned = encode("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + encode(claims);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(Base64.getDecoder().decode(key), "HmacSHA256"));
        byte[] signature = mac.doFinal(unsigned.getBytes(StandardCharsets.UTF_8));
        System.out.println(unsigned + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature));
    }

    private static String encode(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }
}
