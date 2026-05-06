import java.io.*;
import java.net.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.Base64;
import com.sun.net.httpserver.*;

public class Server {
    private static final int WEB_PORT = 8081;
    private static final List<String> logs = new CopyOnWriteArrayList<>();
    private static Connection dbConnection;
    private static final Map<String, WebSession> webSessions = new ConcurrentHashMap<>();
    private static final Random rnd = new Random();
    private static final File IMAGES_DIR = new File("images");
    private static final Path WEB_ROOT = Paths.get("src", "web");

    public static void main(String[] args) {
        log("🚀 Starting Auction Server...");
        if (!initDatabase()) {
            log("🛑 Server startup aborted due to database initialization failure.");
            return;
        }
        startWebServer();
    }

    private static void startWebServer() {
        try {
            if (!IMAGES_DIR.exists() && IMAGES_DIR.mkdirs()) {
                log("🗂️  Created images directory: " + IMAGES_DIR.getAbsolutePath());
            }

            HttpServer webServer = HttpServer.create(new InetSocketAddress(WEB_PORT), 0);

            webServer.createContext("/", exchange -> {
                String reqPath = exchange.getRequestURI().getPath();
                if (reqPath.equals("/") || reqPath.isEmpty())
                    reqPath = "/index.html";

                Path filePath = WEB_ROOT.resolve(reqPath.substring(1)).normalize();
                if (!filePath.startsWith(WEB_ROOT)) {
                    sendText(exchange, 403, "Forbidden");
                    return;
                }

                File file = filePath.toFile();
                if (file.exists() && file.isFile()) {
                    byte[] body = Files.readAllBytes(filePath);
                    exchange.getResponseHeaders().set("Content-Type", guessMime(file.getName()));
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                } else {
                    sendText(exchange, 404, "Not Found: " + reqPath);
                }
            });

            webServer.createContext("/images/", exchange -> serveImage(exchange));
            webServer.createContext("/api/new", exchange -> handleNewSession(exchange));
            webServer.createContext("/api/send", exchange -> handleSendCommand(exchange));
            webServer.createContext("/api/poll", exchange -> handlePoll(exchange));
            webServer.createContext("/api/upload-image", exchange -> handleUploadImage(exchange));

            webServer.setExecutor(Executors.newCachedThreadPool());
            webServer.start();

            String ip = getLocalIP();
            log("🌐 Web interface started!");
            log("📱 Local access:  http://localhost:" + WEB_PORT);
            log("📱 Network access: http://" + ip + ":" + WEB_PORT);
            log("📤 Share this link with users: http://" + ip + ":" + WEB_PORT);
        } catch (IOException e) {
            log("❌ Failed to start web server: " + e.getMessage());
        }
    }

    private static void serveImage(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        String name = path.replaceFirst("^/images/?", "");

        if (name.contains("..") || name.contains("/") || name.contains("\\") || name.isEmpty()) {
            sendText(exchange, 400, "Bad Request");
            return;
        }

        File f = new File(IMAGES_DIR, name);
        if (!f.exists() || !f.isFile()) {
            sendText(exchange, 404, "Not Found");
            return;
        }

        String mime = guessMime(name);
        exchange.getResponseHeaders().set("Content-Type", mime);
        exchange.sendResponseHeaders(200, f.length());

        try (OutputStream os = exchange.getResponseBody();
                FileInputStream fis = new FileInputStream(f)) {

            byte[] buf = new byte[8192];
            int r;
            while ((r = fis.read(buf)) != -1) {
                os.write(buf, 0, r);
            }
        }
    }

    private static void handleNewSession(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendText(exchange, 405, "Method Not Allowed");
            return;
        }

        WebSession s = createSession();
        webSend(s, "INFO|Web session created");
        sendText(exchange, 200, s.sid);
    }

    private static void handleSendCommand(HttpExchange exchange) throws IOException {
        addCORS(exchange);

        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendText(exchange, 405, "Method Not Allowed");
            return;
        }

        Map<String, String> q = queryParams(exchange.getRequestURI().getRawQuery());
        String sid = q.get("sid");

        if (sid == null || !webSessions.containsKey(sid)) {
            sendText(exchange, 400, "INVALID_SESSION");
            return;
        }

        String cmd = readBody(exchange);
        WebSession s = webSessions.get(sid);
        s.lastSeen = System.currentTimeMillis();

        handleWebMessage(s, cmd == null ? "" : cmd.trim());
        sendText(exchange, 200, "OK");
    }

    private static void handlePoll(HttpExchange exchange) throws IOException {
        addCORS(exchange);

        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendText(exchange, 405, "Method Not Allowed");
            return;
        }

        Map<String, String> q = queryParams(exchange.getRequestURI().getRawQuery());
        String sid = q.get("sid");

        if (sid == null || !webSessions.containsKey(sid)) {
            sendText(exchange, 200, "");
            return;
        }

        WebSession s = webSessions.get(sid);
        s.lastSeen = System.currentTimeMillis();

        List<String> out = new ArrayList<>();
        String msg;
        while ((msg = s.outQueue.poll()) != null) {
            out.add(msg);
        }

        sendText(exchange, 200, String.join("\n", out));
    }

    private static void handleUploadImage(HttpExchange exchange) throws IOException {
        addCORS(exchange);

        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendText(exchange, 405, "Method Not Allowed");
            return;
        }

        Map<String, String> q = queryParams(exchange.getRequestURI().getRawQuery());
        String sid = q.get("sid");
        String itemIdStr = q.get("itemId");

        if (sid == null || !webSessions.containsKey(sid)) {
            sendText(exchange, 400, "INVALID_SESSION");
            return;
        }

        WebSession s = webSessions.get(sid);
        s.lastSeen = System.currentTimeMillis();

        if (!s.isAdmin) {
            sendText(exchange, 403, "ADMIN_ONLY");
            return;
        }

        if (itemIdStr == null) {
            sendText(exchange, 400, "MISSING_itemId");
            return;
        }

        int itemId;
        try {
            itemId = Integer.parseInt(itemIdStr.trim());
        } catch (Exception e) {
            sendText(exchange, 400, "BAD_itemId");
            return;
        }

        String body = readBody(exchange);
        if (body == null || body.isEmpty()) {
            sendText(exchange, 400, "EMPTY_BODY");
            return;
        }

        try {
            String ext = guessExtFromDataUrl(body);
            byte[] bytes = decodeDataUrlOrBase64(body);

            if (bytes == null || bytes.length == 0) {
                sendText(exchange, 400, "BAD_IMAGE_DATA");
                return;
            }

            String filename = "item_" + itemId + "_" + System.currentTimeMillis() + ext;
            File outFile = new File(IMAGES_DIR, filename);

            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                fos.write(bytes);
            }

            String imageUrl = "/images/" + filename;

            try (PreparedStatement ps = dbConnection.prepareStatement(
                    "UPDATE items SET image_url=? WHERE id=?")) {
                ps.setString(1, imageUrl);
                ps.setInt(2, itemId);
                ps.executeUpdate();
            }

            broadcast("ITEM_IMAGE_UPDATED|" + itemId + "|" + imageUrl);
            sendText(exchange, 200, "OK|" + imageUrl);
            log("🖼️  Image uploaded for item " + itemId + ": " + imageUrl);

        } catch (Exception e) {
            sendText(exchange, 500, "UPLOAD_ERROR|" + e.getMessage());
            log("❌ Upload error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static boolean initDatabase() {
        try {
            Class.forName("org.sqlite.JDBC");
            String url = "jdbc:sqlite:auction.db";

            dbConnection = DriverManager.getConnection(url);
            log("✅ Database connected successfully (SQLite)!");
            createTablesIfNotExist();
            ensureImageUrlColumn();
            return true;
        } catch (ClassNotFoundException e) {
            log("❌ SQLite JDBC driver not found. Add sqlite-jdbc JAR to the runtime classpath.");
            return false;
        } catch (Exception e) {
            log("❌ Database connection failed: " + e.getMessage());
            return false;
        }
    }

    private static void createTablesIfNotExist() {
        try (Statement st = dbConnection.createStatement()) {
            st.execute("CREATE TABLE IF NOT EXISTS users (" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    "username TEXT UNIQUE NOT NULL, " +
                    "password_hash TEXT NOT NULL, " +
                    "is_admin INTEGER DEFAULT 0)");

            st.execute("CREATE TABLE IF NOT EXISTS auctions (" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    "title TEXT NOT NULL, " +
                    "start_time TEXT, " +
                    "end_time TEXT, " +
                    "status TEXT DEFAULT 'active')");

            st.execute("CREATE TABLE IF NOT EXISTS items (" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    "name TEXT NOT NULL, " +
                    "description TEXT, " +
                    "base_price REAL, " +
                    "status TEXT DEFAULT 'OPEN', " +
                    "image_url TEXT)");

            st.execute("CREATE TABLE IF NOT EXISTS auction_items (" +
                    "auction_id INTEGER, " +
                    "item_id INTEGER, " +
                    "PRIMARY KEY (auction_id, item_id), " +
                    "FOREIGN KEY (auction_id) REFERENCES auctions (id), " +
                    "FOREIGN KEY (item_id) REFERENCES items (id))");

            st.execute("CREATE TABLE IF NOT EXISTS bids (" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    "auction_id INTEGER, " +
                    "item_id INTEGER, " +
                    "user_id INTEGER, " +
                    "amount REAL, " +
                    "bid_time TEXT, " +
                    "FOREIGN KEY (auction_id) REFERENCES auctions (id), " +
                    "FOREIGN KEY (item_id) REFERENCES items (id), " +
                    "FOREIGN KEY (user_id) REFERENCES users (id))");

            st.execute("CREATE TABLE IF NOT EXISTS winners (" +
                    "auction_id INTEGER, " +
                    "item_id INTEGER, " +
                    "user_id INTEGER, " +
                    "winning_amount REAL, " +
                    "PRIMARY KEY (auction_id, item_id), " +
                    "FOREIGN KEY (auction_id) REFERENCES auctions (id), " +
                    "FOREIGN KEY (item_id) REFERENCES items (id), " +
                    "FOREIGN KEY (user_id) REFERENCES users (id))");
            log("📊 Tables initialized successfully!");
        } catch (SQLException e) {
            log("⚠️ Could not initialize tables: " + e.getMessage());
        }
    }

    private static void ensureImageUrlColumn() {
        boolean hasImageUrl = false;
        try (Statement st = dbConnection.createStatement();
                ResultSet rs = st.executeQuery("PRAGMA table_info(items)")) {
            while (rs.next()) {
                if ("image_url".equalsIgnoreCase(rs.getString("name"))) {
                    hasImageUrl = true;
                    break;
                }
            }
        } catch (SQLException e) {
            log("⚠️ Could not inspect items table schema: " + e.getMessage());
            return;
        }

        if (hasImageUrl) {
            return;
        }

        try (Statement st = dbConnection.createStatement()) {
            st.execute("ALTER TABLE items ADD COLUMN image_url TEXT");
        } catch (SQLException e) {
            log("⚠️ Could not ensure image_url column: " + e.getMessage());
        }
    }

    public static synchronized void log(String message) {
        String line = "[" + new java.util.Date() + "] " + message;
        logs.add(line);
        System.out.println(line);
        if (logs.size() > 1000)
            logs.remove(0);
    }

    private static String getLocalIP() {
        try {
            return InetAddress.getLocalHost().getHostAddress();
        } catch (Exception e) {
            return "localhost";
        }
    }

    private static void addCORS(HttpExchange ex) {
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
    }

    private static String readBody(HttpExchange ex) throws IOException {
        try (InputStream is = ex.getRequestBody();
                ByteArrayOutputStream bos = new ByteArrayOutputStream()) {

            byte[] buf = new byte[4096];
            int r;
            while ((r = is.read(buf)) != -1) {
                bos.write(buf, 0, r);
            }
            return bos.toString("UTF-8");
        }
    }

    private static void sendText(HttpExchange ex, int code, String text) throws IOException {
        byte[] b = text.getBytes("UTF-8");
        ex.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
        ex.sendResponseHeaders(code, b.length);

        try (OutputStream os = ex.getResponseBody()) {
            os.write(b);
        }
    }

    private static Map<String, String> queryParams(String raw) {
        Map<String, String> m = new HashMap<>();
        if (raw == null || raw.isEmpty())
            return m;

        for (String p : raw.split("&")) {
            if (p.isEmpty())
                continue;

            String[] kv = p.split("=", 2);
            String key = urlDecode(kv[0]);
            String value = kv.length > 1 ? urlDecode(kv[1]) : "";
            m.put(key, value);
        }

        return m;
    }

    private static String urlDecode(String s) {
        try {
            return URLDecoder.decode(s, "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }

    private static WebSession createSession() {
        String sid = UUID.randomUUID().toString().replace("-", "") +
                Long.toHexString(rnd.nextLong());
        WebSession s = new WebSession(sid);
        webSessions.put(sid, s);
        return s;
    }

    public static String hashPassword(String password) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            byte[] h = d.digest(password.getBytes("UTF-8"));

            StringBuilder sb = new StringBuilder();
            for (byte b : h) {
                String x = Integer.toHexString(0xff & b);
                if (x.length() == 1)
                    sb.append('0');
                sb.append(x);
            }
            return sb.toString();
        } catch (Exception e) {
            log("❌ Hash error: " + e.getMessage());
            return null;
        }
    }

    private static String guessMime(String name) {
        String n = name.toLowerCase();
        if (n.endsWith(".png"))
            return "image/png";
        if (n.endsWith(".jpg") || n.endsWith(".jpeg"))
            return "image/jpeg";
        if (n.endsWith(".css"))
            return "text/css";
        if (n.endsWith(".js"))
            return "application/javascript";
        return "text/html";
    }

    private static String guessExtFromDataUrl(String data) {
        if (data.startsWith("data:image/png"))
            return ".png";
        if (data.startsWith("data:image/jpeg"))
            return ".jpg";
        return ".jpg";
    }

    private static byte[] decodeDataUrlOrBase64(String data) {
        try {
            String b64 = data;
            int c = data.indexOf(',');

            if (data.startsWith("data:") && c >= 0) {
                b64 = data.substring(c + 1);
            }

            return Base64.getDecoder().decode(b64);
        } catch (Exception e) {
            return null;
        }
    }

    private static void webSend(WebSession s, String msg) {
        if (s != null)
            s.outQueue.offer(msg);
    }

    private static void webBroadcast(String msg, WebSession exclude) {
        for (WebSession s : webSessions.values()) {
            if (exclude == null || !s.sid.equals(exclude.sid)) {
                webSend(s, msg);
            }
        }
    }

    public static void broadcast(String msg) {
        webBroadcast(msg, null);
    }

    private static void logWinnersToConsole(int aId, String aName) throws SQLException {
        log("═════ 🏆 WINNERS for " + aName + " ═════");

        String sql = "SELECT i.name,u.username,w.winning_amount " +
                "FROM winners w " +
                "JOIN items i ON w.item_id=i.id " +
                "JOIN users u ON w.user_id=u.id " +
                "WHERE w.auction_id=? " +
                "ORDER BY w.winning_amount DESC";

        try (PreparedStatement ps = dbConnection.prepareStatement(sql)) {
            ps.setInt(1, aId);
            ResultSet rs = ps.executeQuery();

            int c = 0;
            double t = 0;

            while (rs.next()) {
                c++;
                double amt = rs.getDouble("winning_amount");
                t += amt;

                log("🥇 #" + c + ": " +
                        rs.getString("username") +
                        " won " +
                        rs.getString("name") +
                        " for $" +
                        String.format("%.2f", amt));
            }

            if (c > 0) {
                log("Total Revenue: $" + String.format("%.2f", t));
            } else {
                log("⚠️ No bids placed.");
            }

            log("════════════════════════════════════════");
        }
    }

    // -------------------- Web command handling --------------------

    private static void handleWebMessage(WebSession s, String message) {
        if (message == null || message.isEmpty())
            return;

        log("🌍 WEB CMD: " + message + (s.loggedIn ? " from " + s.username : ""));

        String[] parts = message.split(" ", 2);
        String cmd = parts[0];

        try {
            switch (cmd) {
                case "REGISTER":
                    handleWebRegister(s, parts, false);
                    break;
                case "REGISTER_ADMIN":
                    handleWebRegister(s, parts, true);
                    break;
                case "LOGIN":
                    handleWebLogin(s, parts);
                    break;
                case "LIST_AUCTIONS":
                    handleWebListAuctions(s);
                    break;
                case "LIST_ITEMS":
                    handleWebListItems(s);
                    break;
                case "BID":
                    handleWebBid(s, parts);
                    break;
                case "SHOW_BIDS":
                    handleWebShowBids(s, parts);
                    break;
                case "ADD_ITEM":
                    handleWebAddItem(s, parts);
                    break;
                case "CREATE_AUCTION":
                    handleWebCreateAuction(s, parts);
                    break;
                case "ASSIGN_ITEMS":
                    handleWebAssignItems(s, parts);
                    break;
                case "CLOSE_AUCTION":
                    handleWebCloseAuction(s, parts);
                    break;
                case "VIEW_WINNERS":
                    handleWebViewWinners(s, parts);
                    break;
                default:
                    webSend(s, "ERROR|Unknown command: " + cmd);
            }
        } catch (Exception e) {
            webSend(s, "ERROR|" + e.getMessage());
            log("❌ Web cmd error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static void handleWebRegister(WebSession s, String[] p, boolean a) throws SQLException {
        if (p.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        String[] c = p[1].split(" ");
        if (c.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        String u = c[0];
        String pw = c[1];
        String h = hashPassword(pw);

        try (PreparedStatement ps = dbConnection.prepareStatement(
                "INSERT INTO users(username,password_hash,is_admin)VALUES(?,?,?)")) {
            ps.setString(1, u);
            ps.setString(2, h);
            ps.setInt(3, a ? 1 : 0);
            ps.executeUpdate();
        }

        webSend(s, "REGISTER_SUCCESS|Success");
        log("✅ Web " + (a ? "ADM" : "USR") + ":" + u);
    }

    private static void handleWebLogin(WebSession s, String[] p) throws SQLException {
        if (p.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        String[] c = p[1].split(" ");
        if (c.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        String u = c[0];
        String pw = c[1];
        String h = hashPassword(pw);

        try (PreparedStatement ps = dbConnection.prepareStatement(
                "SELECT id,username,is_admin FROM users WHERE username=? AND password_hash=?")) {

            ps.setString(1, u);
            ps.setString(2, h);

            ResultSet rs = ps.executeQuery();
            if (rs.next()) {
                s.userId = rs.getInt("id");
                s.username = rs.getString("username");
                s.isAdmin = rs.getInt("is_admin") == 1;
                s.loggedIn = true;

                webSend(s, "LOGIN_SUCCESS|" + s.userId + "|" + s.username + "|" + s.isAdmin);
                log("✅ Web user:" + s.username + (s.isAdmin ? "(A)" : ""));
            } else {
                webSend(s, "ERROR|Invalid user/pass");
            }
        }
    }

    private static void handleWebListAuctions(WebSession s) throws SQLException {
        String sql = "SELECT id,title,start_time,end_time,status FROM auctions ORDER BY id DESC";
        StringBuilder sb = new StringBuilder("AUCTIONS_LIST|");

        try (Statement st = dbConnection.createStatement();
                ResultSet rs = st.executeQuery(sql)) {

            boolean any = false;

            while (rs.next()) {
                any = true;
                sb.append(rs.getInt("id")).append("|")
                        .append(rs.getString("title")).append("|")
                        .append(rs.getTimestamp("start_time")).append("|")
                        .append(rs.getTimestamp("end_time")).append("|")
                        .append(rs.getString("status"))
                        .append(";;");
            }

            if (!any)
                sb.append(" ");
            webSend(s, sb.toString());
        }
    }

    private static void handleWebListItems(WebSession s) throws SQLException {
        String sql = "SELECT id,name,description,base_price,image_url " +
                "FROM items WHERE status='OPEN' ORDER BY id DESC";

        StringBuilder sb = new StringBuilder("ITEMS_LIST|");

        try (Statement st = dbConnection.createStatement();
                ResultSet rs = st.executeQuery(sql)) {

            boolean any = false;

            while (rs.next()) {
                any = true;
                sb.append(rs.getInt("id")).append("|")
                        .append(rs.getString("name")).append("|")
                        .append(rs.getString("description")).append("|")
                        .append(rs.getDouble("base_price"));

                String u = rs.getString("image_url");
                if (u != null && !u.isEmpty()) {
                    sb.append("|").append(u);
                }
                sb.append(";;");
            }

            if (!any)
                sb.append(" ");
            webSend(s, sb.toString());
        }
    }

    private static void handleWebBid(WebSession s, String[] p) throws SQLException {
        if (!s.loggedIn) {
            webSend(s, "E|Login");
            return;
        }

        if (p.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        String[] ps = p[1].split(" ");
        if (ps.length < 3) {
            webSend(s, "E|Inv");
            return;
        }

        int a = Integer.parseInt(ps[0]);
        int i = Integer.parseInt(ps[1]);
        double m = Double.parseDouble(ps[2]);

        // Check auction
        try (PreparedStatement st = dbConnection.prepareStatement(
                "SELECT status FROM auctions WHERE id=?")) {
            st.setInt(1, a);
            ResultSet r = st.executeQuery();

            if (!r.next()) {
                webSend(s, "E|No auction");
                return;
            }

            if ("closed".equalsIgnoreCase(r.getString("status"))) {
                webSend(s, "E|Auction closed");
                return;
            }
        }

        // Check item assigned to auction
        try (PreparedStatement st = dbConnection.prepareStatement(
                "SELECT 1 FROM auction_items WHERE auction_id=? AND item_id=?")) {
            st.setInt(1, a);
            st.setInt(2, i);
            ResultSet r = st.executeQuery();

            if (!r.next()) {
                webSend(s, "E|Item not in auction");
                return;
            }
        }

        // Check item status and base price
        try (PreparedStatement st = dbConnection.prepareStatement(
                "SELECT status,base_price FROM items WHERE id=?")) {
            st.setInt(1, i);
            ResultSet r = st.executeQuery();

            if (r.next()) {
                if ("CLOSED".equals(r.getString("status"))) {
                    webSend(s, "E|Item closed");
                    return;
                }

                if (m < r.getDouble("base_price")) {
                    webSend(s, "E|Bid>=base");
                    return;
                }
            }
        }

        // Check highest bid
        try (PreparedStatement st = dbConnection.prepareStatement(
                "SELECT MAX(amount)m FROM bids WHERE auction_id=? AND item_id=?")) {
            st.setInt(1, a);
            st.setInt(2, i);
            ResultSet r = st.executeQuery();

            if (r.next()) {
                if (r.getDouble("m") > 0 && m <= r.getDouble("m")) {
                    webSend(s, "E|Bid>high");
                    return;
                }
            }
        }

        // Insert bid
        try (PreparedStatement st = dbConnection.prepareStatement(
                "INSERT INTO bids(auction_id,item_id,user_id,amount,bid_time)VALUES(?,?,?,?,?)")) {
            st.setInt(1, a);
            st.setInt(2, i);
            st.setInt(3, s.userId);
            st.setDouble(4, m);
            st.setString(5, new Timestamp(System.currentTimeMillis()).toString());
            st.executeUpdate();
        }

        webSend(s, "BID_SUCCESS|Bid $" + m + " placed");
        log("💰 Web bid:$" + m);

        broadcast("NEW_BID|" + a + "|" + i + "|" + m + "|" + s.username);
    }

    private static void handleWebShowBids(WebSession s, String[] p) throws SQLException {
        int a = Integer.parseInt(p[1].trim());

        String sql = "SELECT i.id,i.name,MAX(b.amount)h," +
                " (SELECT u.username FROM bids b2 " +
                "  JOIN users u ON b2.user_id=u.id " +
                "  WHERE b2.auction_id=? AND b2.item_id=i.id " +
                "  ORDER BY b2.amount DESC LIMIT 1) hb " +
                "FROM bids b " +
                "JOIN items i ON b.item_id=i.id " +
                "WHERE b.auction_id=? " +
                "GROUP BY i.id,i.name";

        StringBuilder sb = new StringBuilder("CURRENT_BIDS|");

        try (PreparedStatement ps = dbConnection.prepareStatement(sql)) {
            ps.setInt(1, a);
            ps.setInt(2, a);

            ResultSet rs = ps.executeQuery();
            boolean any = false;

            while (rs.next()) {
                any = true;
                sb.append(rs.getInt("id")).append("|")
                        .append(rs.getString("name")).append("|")
                        .append(rs.getDouble("h")).append("|")
                        .append(rs.getString("hb"))
                        .append(";;");
            }

            if (!any)
                sb.append(" ");
            webSend(s, sb.toString());
        }
    }

    private static void handleWebAddItem(WebSession s, String[] p) throws SQLException {
        if (!s.isAdmin) {
            webSend(s, "E|Admin");
            return;
        }

        if (p.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        String[] ps = p[1].split("\\|");
        if (ps.length < 3) {
            webSend(s, "E|Inv");
            return;
        }

        String n = ps[0];
        String d = ps[1];
        double price = Double.parseDouble(ps[2]);

        try (PreparedStatement st = dbConnection.prepareStatement(
                "INSERT INTO items(name,description,base_price,status)VALUES(?,?,?,'OPEN')")) {
            st.setString(1, n);
            st.setString(2, d);
            st.setDouble(3, price);
            st.executeUpdate();
        }

        webSend(s, "ITEM_ADDED|Success");
        log("✅ Web item:" + n);
        broadcast("NEW_ITEM_ALERT|" + n + "|" + price);
    }

    private static void handleWebCreateAuction(WebSession s, String[] p) throws SQLException {
        if (!s.isAdmin) {
            webSend(s, "E|Admin");
            return;
        }

        if (p.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        String[] ps = p[1].split("\\|");
        if (ps.length < 3) {
            webSend(s, "E|Inv");
            return;
        }

        String t = ps[0];
        String st = ps[1];
        String e = ps[2];

        try (PreparedStatement s_ = dbConnection.prepareStatement(
                "INSERT INTO auctions(title,start_time,end_time,status)VALUES(?,?,?,'active')")) {
            s_.setString(1, t);
            s_.setString(2, st);
            s_.setString(3, e);
            s_.executeUpdate();
        }

        webSend(s, "AUCTION_CREATED|Success");
        log("✅ Web auction:" + t);
        broadcast("NEW_AUCTION_ALERT|" + t);
    }

    private static void handleWebAssignItems(WebSession s, String[] p) throws SQLException {
        if (!s.isAdmin) {
            webSend(s, "E|Admin");
            return;
        }

        if (p.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        String[] ps = p[1].split(" ");
        if (ps.length < 2) {
            webSend(s, "E|Inv");
            return;
        }

        int a = Integer.parseInt(ps[0]);
        String[] ids = ps[1].split(",");

        int c = 0;

        try (PreparedStatement st = dbConnection.prepareStatement(
                "INSERT OR IGNORE INTO auction_items(auction_id,item_id)VALUES(?,?)")) {

            for (String id : ids) {
                st.setInt(1, a);
                st.setInt(2, Integer.parseInt(id.trim()));
                c += st.executeUpdate();
            }
        }

        webSend(s, "ITEMS_ASSIGNED|" + c + " items assigned");
        log("✅ " + c + " items assigned");
    }

    private static void handleWebCloseAuction(WebSession s, String[] p) throws SQLException {
        if (!s.isAdmin) {
            webSend(s, "E|Admin");
            return;
        }

        int a = Integer.parseInt(p[1].trim());
        String n = "";

        // Get auction title and status
        try (PreparedStatement st = dbConnection.prepareStatement(
                "SELECT title,status FROM auctions WHERE id=?")) {
            st.setInt(1, a);
            ResultSet rs = st.executeQuery();

            if (!rs.next()) {
                webSend(s, "E|Not found");
                return;
            }

            n = rs.getString("title");

            if ("closed".equalsIgnoreCase(rs.getString("status"))) {
                webSend(s, "E|Already closed");
                return;
            }
        }

        try (PreparedStatement clearWinners = dbConnection.prepareStatement(
            "DELETE FROM winners WHERE auction_id=?")) {
            clearWinners.setInt(1, a);
            clearWinners.executeUpdate();
        }

        String wSql = "INSERT INTO winners(auction_id,item_id,user_id,winning_amount) " +
            "SELECT b.auction_id,b.item_id,b.user_id,b.amount " +
            "FROM bids b " +
            "WHERE b.auction_id=? AND b.id=( " +
            "  SELECT b2.id FROM bids b2 " +
            "  WHERE b2.auction_id=b.auction_id AND b2.item_id=b.item_id " +
            "  ORDER BY b2.amount DESC,b2.bid_time DESC,b2.id DESC LIMIT 1)";

        try (PreparedStatement st = dbConnection.prepareStatement(wSql)) {
            st.setInt(1, a);
            st.executeUpdate();
        }

        try (PreparedStatement st = dbConnection.prepareStatement(
                "UPDATE auctions SET status='closed' WHERE id=?")) {
            st.setInt(1, a);

            if (st.executeUpdate() > 0) {
                try (PreparedStatement st2 = dbConnection.prepareStatement(
                    "UPDATE items SET status='CLOSED' " +
                        "WHERE id IN (SELECT item_id FROM auction_items WHERE auction_id=?)")) {
                    st2.setInt(1, a);
                    st2.executeUpdate();
                }

                logWinnersToConsole(a, n);
                webSend(s, "AUCTION_CLOSED|" + a + "|" + n);
                broadcast("AUCTION_CLOSED|" + a + "|" + n);
                log("🔒 Auction " + a + " closed");
            }
        }
    }

    private static void handleWebViewWinners(WebSession s, String[] p) throws SQLException {
        int a = Integer.parseInt(p[1].trim());

        String sql = "SELECT w.item_id,i.name,u.username,w.winning_amount " +
                "FROM winners w " +
                "JOIN items i ON w.item_id=i.id " +
                "JOIN users u ON w.user_id=u.id " +
                "WHERE w.auction_id=? " +
                "ORDER BY w.winning_amount DESC";

        StringBuilder sb = new StringBuilder("WINNERS_LIST|");

        try (PreparedStatement ps = dbConnection.prepareStatement(sql)) {
            ps.setInt(1, a);
            ResultSet rs = ps.executeQuery();

            boolean any = false;
            while (rs.next()) {
                any = true;
                sb.append(rs.getInt("item_id")).append("|")
                        .append(rs.getString("name")).append("|")
                        .append(rs.getString("username")).append("|")
                        .append(rs.getDouble("winning_amount"))
                        .append(";;");
            }

            if (!any)
                sb.append(" ");
            webSend(s, sb.toString());
        }
    }

    static class WebSession {
        final String sid;
        int userId = -1;
        String username = "";
        boolean isAdmin = false;
        boolean loggedIn = false;

        final Queue<String> outQueue = new ConcurrentLinkedQueue<>();
        volatile long lastSeen = System.currentTimeMillis();

        WebSession(String sid) {
            this.sid = sid;
        }
    }
}
