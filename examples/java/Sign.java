import java.nio.file.*;
import java.security.*;
import java.util.Arrays;

// Java's standard SunPKCS11 provider, with ordinary JCA application code.
class Sign {
  public static void main(String[] args) throws Exception {
    String module=System.getenv().getOrDefault("HSM_PKCS11_MODULE","/opt/p11-kit-client.so");
    String index=System.getenv().getOrDefault("HSM_SLOT_INDEX","0");
    Path config=Files.createTempFile("hsm-java-",".cfg");
    Files.writeString(config,"name=HsmLab\nlibrary="+module+"\nslotListIndex="+index+"\nattributes(generate,CKO_PRIVATE_KEY,*)={\nCKA_TOKEN=false\nCKA_PRIVATE=true\nCKA_SENSITIVE=true\nCKA_EXTRACTABLE=false\nCKA_SIGN=true\n}\nattributes(generate,CKO_PUBLIC_KEY,*)={\nCKA_TOKEN=false\nCKA_VERIFY=true\n}\n");
    char[] pin=Files.readString(Path.of(System.getenv("HSM_PIN_FILE"))).replaceFirst("\\r?\\n$", "").toCharArray();
    try {
      Provider provider=Security.getProvider("SunPKCS11").configure(config.toString());
      Security.addProvider(provider);KeyStore store=KeyStore.getInstance("PKCS11",provider);store.load(null,pin);
      KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA",provider);generator.initialize(2048);KeyPair keys=generator.generateKeyPair();
      byte[] data="HSM Lab: Java signature".getBytes(java.nio.charset.StandardCharsets.UTF_8);
      Signature signer=Signature.getInstance("SHA256withRSA",provider);signer.initSign(keys.getPrivate());signer.update(data);byte[] signature=signer.sign();
      Signature verifier=Signature.getInstance("SHA256withRSA","SunRsaSign");verifier.initVerify(keys.getPublic());verifier.update(data);if(!verifier.verify(signature))throw new Exception("independent verification failed");
      verifier.initVerify(keys.getPublic());verifier.update("modified".getBytes());if(verifier.verify(signature))throw new Exception("modified message accepted");
      ((AuthProvider)provider).logout();System.out.println("PASS Java SunPKCS11 signing; independent verification and modified-message rejection");
    } finally { Arrays.fill(pin,'\0');Files.deleteIfExists(config); }
  }
}
