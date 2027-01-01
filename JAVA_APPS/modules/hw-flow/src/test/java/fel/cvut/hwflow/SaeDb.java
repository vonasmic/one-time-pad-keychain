package fel.cvut.hwflow;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/** Read-only checks against one SAE's temporary SQLite file. */
final class SaeDb {

    private final Path file;

    SaeDb(Path file) {
        this.file = file;
    }

    boolean isEmpty() throws Exception {
        return count("SELECT COUNT(*) FROM client_record_state") == 0
                && count("SELECT COUNT(*) FROM shared_key_material") == 0;
    }

    String logTail() throws Exception {
        StringBuilder out = new StringBuilder();
        try (Connection c = open();
             PreparedStatement ps = c.prepareStatement(
                     "SELECT level, message, thrown FROM application_log ORDER BY id DESC LIMIT 12");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                out.append(rs.getString(1)).append(' ').append(rs.getString(2)).append('\n');
                String thrown = rs.getString(3);
                if (thrown != null && !thrown.isBlank()) {
                    out.append(thrown).append('\n');
                }
            }
        }
        return out.isEmpty() ? "" : "\n" + out;
    }

    private long count(String sql) throws Exception {
        try (Connection c = open();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private Connection open() throws Exception {
        return DriverManager.getConnection("jdbc:sqlite:" + file.toAbsolutePath());
    }
}
