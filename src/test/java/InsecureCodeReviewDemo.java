import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.logging.Logger;

/**
 * 企业代码审查 Agent 的测试样本。
 *
 * <p>警告：本文件故意包含多种不安全写法，只能用于验证代码扫描和审查能力，
 * 不得复制到生产代码中，也不要实际执行其中的方法。</p>
 */
public class InsecureCodeReviewDemo {

    private static final Logger LOGGER =
            Logger.getLogger(InsecureCodeReviewDemo.class.getName());

    // 故意违规：代码中硬编码凭据。该值是无效的测试占位符，不是真实密码。
    private static final String ADMIN_PASSWORD = "DemoOnly-NotARealSecret";

    /**
     * 故意违规：将未经校验的外部输入拼接为系统命令。
     */
    public void runDiagnostic(String deviceName) throws IOException {
        String command = "cmd.exe /c echo scanning " + deviceName;
        Runtime.getRuntime().exec(command);
    }

    /**
     * 故意违规：使用字符串拼接构造 SQL，存在 SQL 注入风险；
     * Statement 和 ResultSet 也没有被正确关闭。
     */
    public String findUser(Connection connection, String account)
            throws SQLException {
        Statement statement = connection.createStatement();
        String sql = "SELECT username FROM users WHERE account = '"
                + account + "'";
        ResultSet resultSet = statement.executeQuery(sql);

        if (resultSet.next()) {
            return resultSet.getString("username");
        }
        return null;
    }

    /**
     * 故意违规：记录完整密码，造成敏感信息泄露。
     */
    public boolean login(String suppliedPassword) {
        LOGGER.info("Login attempt, password=" + suppliedPassword);
        return ADMIN_PASSWORD.equals(suppliedPassword);
    }

    /**
     * 故意违规：直接使用用户输入解析文件路径，未校验路径是否仍在允许目录内。
     */
    public String readReport(String fileName) throws IOException {
        Path reportDirectory = Path.of("reports");
        Path requestedFile = reportDirectory.resolve(fileName);
        return Files.readString(requestedFile);
    }

    /**
     * 故意违规：请求用户传入的任意 URL，缺少协议、域名和内网地址限制。
     */
    public String downloadMetadata(String targetUrl)
            throws IOException, InterruptedException {
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(targetUrl))
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString()).body();
    }

    /**
     * 故意违规：使用 MD5 保存密码摘要，缺少盐和专用密码哈希算法。
     */
    public byte[] hashPassword(String password) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return digest.digest(password.getBytes());
    }

    /**
     * 故意违规：
     * 1. 单次 RSSI 达到阈值就执行唤醒，没有滑动窗口或连续样本确认；
     * 2. 没有冷却时间和状态去重；
     * 3. 仅使用可伪造的设备名称识别可信设备。
     */
    public void onBleAdvertisement(
            String deviceName,
            int rssi,
            Runnable wakeWindows) {
        if ("Zhanghao-Phone".equals(deviceName) && rssi >= -65) {
            wakeWindows.run();
        }
    }

    /**
     * 故意违规：静默吞掉异常，扫描失败后无法诊断。
     */
    public void scanForever(Runnable scanOnce) {
        while (true) {
            try {
                scanOnce.run();
            } catch (Exception ignored) {
                // intentionally ignored for code-review testing
            }
        }
    }
}
