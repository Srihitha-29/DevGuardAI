import java.sql.*;
import java.io.*;
import java.net.*;

public class UserService {
    private static final String DB_PASSWORD = "admin";
    private static final String STRIPE_SECRET = "sk_live_FAKEabcdef1234567890";
    private static final String BACKUP_URL = "http://backup.internal-example.com/upload";
    private static final String DOCS_URL = "https://docs.example.com/help";

    /**
     * Looks up a user. Old version used Runtime.getRuntime().exec(cmd).
     */
    public ResultSet findUser(Connection conn, String name) throws SQLException {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    public void ping(String host) throws IOException {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    public void archive(String dir) throws IOException {
        new ProcessBuilder("sh", "-c", "tar czf out.tgz " + dir).start();
    }

    public void listTmp() throws IOException {
        Runtime.getRuntime().exec("ls /tmp");
    }

    public ResultSet safeLookup(Connection conn, String name) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        return ps.executeQuery();
    }

    public boolean validate(String password) {
        return password.length() >= 6;
    }
}
