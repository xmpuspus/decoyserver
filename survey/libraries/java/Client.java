import java.sql.DriverManager;
import java.util.Properties;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;

/** Java libraries with the settings that their guides show. Client CASE PORT */
public class Client {
  static final String HOST = "server.test";
  static final String PASSWORD = System.getenv("PASSWORD");
  static final String AUTHORITY = System.getenv("AUTHORITY");
  static int port;

  public static void main(String[] words) throws Exception {
    port = Integer.parseInt(words[1]);
    DriverManager.setLoginTimeout(12);
    try {
      switch (words[0]) {
        case "java-pg-default" -> connect("postgresql", "");
        case "java-pg-require" -> connect("postgresql", "?sslmode=require");
        case "java-pg-ssl-true" -> connect("postgresql", "?ssl=true");
        case "java-pg-fixed" -> connect("postgresql", "?sslmode=verify-full&sslrootcert=" + AUTHORITY);
        case "java-mysql-default" -> connect("mysql", "");
        case "java-mysql-required" -> connect("mysql", "?sslMode=REQUIRED");
        case "java-mysql-fixed" -> connect("mysql", "?sslMode=VERIFY_IDENTITY");
        case "java-mariadb-trust" -> connect("mariadb", "?sslMode=trust");
        case "java-mariadb-verify-full" -> connect("mariadb", "?sslMode=verify-full");
        case "spring-mail-starttls" -> sendMail(false);
        case "spring-mail-fixed" -> sendMail(true);
        default -> throw new IllegalArgumentException(words[0]);
      }
    } catch (Exception error) {
      Throwable cause = error;
      while (cause.getCause() != null) cause = cause.getCause();
      System.out.println(error.getMessage() + " | " + cause.getMessage());
    }
  }

  static void connect(String driver, String settings) throws Exception {
    DriverManager.getConnection("jdbc:" + driver + "://" + HOST + ":" + port + "/db" + settings, "app", PASSWORD);
  }

  static void sendMail(boolean required) {
    JavaMailSenderImpl sender = new JavaMailSenderImpl();
    sender.setHost(HOST);
    sender.setPort(port);
    sender.setUsername("app");
    sender.setPassword(PASSWORD);
    Properties settings = sender.getJavaMailProperties();
    settings.put("mail.smtp.auth", "true");
    settings.put("mail.smtp.starttls.enable", "true");
    if (required) settings.put("mail.smtp.starttls.required", "true");

    SimpleMailMessage message = new SimpleMailMessage();
    message.setFrom("a@server.test");
    message.setTo("b@server.test");
    message.setText("x");
    sender.send(message);
  }
}
