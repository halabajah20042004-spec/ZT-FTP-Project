package Server;

import java.io.*;
import java.net.Socket;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
/**
 * This class runs as a separate thread for each connected client.
 * It implements the Zero-Trust verification logic and processes all FTP commands.
 */

public class ClientHandler extends Thread {
    private Socket clientSocket;
    private SecurityManager securityManager;
    private DataInputStream input;
    private DataOutputStream output;

    private String sessionKey = null;// Stored after successful login
    private int failureCounter = 0; // Requirement: Connection terminates after 3 failed key attempts
    private String currentUser = null;
    private String currentRole = null;// "normal" or "super"
    private File userStorageDir;

    private static final String LOG_FILE = "server_log.txt";

    public ClientHandler(Socket clientSocket, SecurityManager securityManager) {
        this.clientSocket = clientSocket;
        this.securityManager = securityManager;
    }

    @Override
    public void run() {
        try {
            input = new DataInputStream(clientSocket.getInputStream());
            output = new DataOutputStream(clientSocket.getOutputStream());

            // Phase 1: Authentication Loop
            // Client MUST login before being allowed to do anything else
            while (sessionKey == null) {
                String loginRequest = input.readUTF();
                if (loginRequest.startsWith("LOGIN")) {
                    handleLogin(loginRequest);
                } else {
                    output.writeUTF("401 Please Login First");
                }
            }

            // Phase 2: Command Loop
            // Once authenticated, the server processes commands like LIST, UPLOAD, etc.
            while (true) {
                String request = input.readUTF();
                if (request.equals("EXIT")) {
                    log("DISCONNECT", "User exited normally");
                    break;
                }
                // If handleRequest returns false, it means the connection was terminated (3 strikes)
                if (!handleRequest(request)) break;
            }
        } catch (EOFException e) {
            log("DISCONNECT", "Connection dropped abruptly");
        } catch (IOException e) {
            log("ERROR", "Connection Error: " + e.getMessage());
        } finally {
            closeConnection();
        }
    }
    /**
     * Processes LOGIN <username> <password>
     */
    private void handleLogin(String loginLine) throws IOException {
        String[] parts = loginLine.split(" ");
        if (parts.length != 3) {
            output.writeUTF("ERROR: Invalid format");
            return;
        }
        String username = parts[1];
        String password = parts[2];

        // Use SecurityManager to verify credentials and get a session key
        String key = securityManager.authenticate(username, password);

        if (key != null) {
            this.sessionKey = key;
            this.currentUser = username;
            this.currentRole = securityManager.getUserRole(key);
            // Assign the user to their specific folder in the server storage
            this.userStorageDir = new File("server_storage", username);
            if (!this.userStorageDir.exists()) this.userStorageDir.mkdirs();

            output.writeUTF("200 " + sessionKey + " " + currentRole);
            log("LOGIN", "Success (Role: " + currentRole + ")");
        } else {
            output.writeUTF("LOGIN_FAILED: Invalid credentials");
            log("LOGIN", "Failed attempt for user: " + username);
        }
    }

    /**
     * Handles all commands after authentication.
     * Verifies the session key for every request (Zero-Trust).
     * @return false if the connection should be terminated, true otherwise.
     */
    private boolean handleRequest(String request) throws IOException {
        String[] parts = request.split(" ");
        if (parts.length < 2) {
            output.writeUTF("ERROR: Invalid format");
            return true;
        }

        String command = parts[0].toUpperCase();
        String providedKey = parts[1];

        // Verify session key. Trust nothing from the client
        if (!providedKey.equals(sessionKey)) {
            failureCounter++;
            log("SECURITY", "Invalid Session Key Provided (" + failureCounter + "/3)");
            
            // Termination after 3 failed attempts
            if (failureCounter >= 3) {
                output.writeUTF("TERM: Connection Terminated due to security strikes");
                return false; // Terminates the command loop
            }
            
            output.writeUTF("403 Invalid Session Key. Strike " + failureCounter + "/3");
            return true;
        }
        // Reset strikes upon a successful, valid command
        failureCounter = 0; 
        executeCommand(command, parts);
        return true;
    }

    /**
     * Executes the specific FTP command after the key is validated.
     */
    private void executeCommand(String command, String[] parts) throws IOException {
        switch (command) {
            case "LIST":
                StringBuilder sb = new StringBuilder();
                // SUPER ROLE: Can see all directories
                if (currentRole.equalsIgnoreCase("super")) {
                    File rootStorage = new File("server_storage");
                    File[] allDirs = rootStorage.listFiles();
                    if (allDirs != null) {
                        for (File dir : allDirs) {
                            if (dir.isDirectory()) {
                                sb.append(dir.getName()).append(" (DIR)\n");
                                listRecursive(dir, sb, "  ");
                            }
                        }
                    }
                } else {
                    // NORMAL ROLE: Can only see their own folder
                    listRecursive(userStorageDir, sb, "");
                }
                output.writeUTF(sb.length() > 0 ? sb.toString() : "(Empty)");
                log("LIST", "Files listed");
                break;

            case "UPLOAD":
                if (parts.length < 3) { output.writeUTF("ERROR: No filename"); break; }
                String upFilename = parts[2];
                output.writeUTF("200 Ready");
                long size = input.readLong();
                File fileToSave = new File(userStorageDir, upFilename);
                // Receive raw bytes and save to disk
                try (FileOutputStream fos = new FileOutputStream(fileToSave)) {
                    byte[] buffer = new byte[4096];
                    long total = 0;
                    while (total < size) {
                        int read = input.read(buffer, 0, (int) Math.min(buffer.length, size - total));
                        fos.write(buffer, 0, read);
                        total += read;
                    }
                }
                output.writeUTF("Upload Complete");
                log("UPLOAD", "File saved: " + upFilename);
                break;

            case "DOWNLOAD":
                if (parts.length < 3) { output.writeUTF("ERROR: No filename"); break; }
                String downPath = parts[2];
                // NORMAL users are restricted to their own directory
                File fileToSend = (currentRole.equalsIgnoreCase("normal")) ? 
                                 new File(userStorageDir, downPath) : new File("server_storage", downPath);

                if (!fileToSend.exists() || !fileToSend.isFile()) {
                    output.writeUTF("File not found");
                    break;
                }
                output.writeUTF("200 OK");
                output.writeLong(fileToSend.length());
                try (FileInputStream fis = new FileInputStream(fileToSend)) {
                    byte[] buffer = new byte[4096];
                    int read;
                    while ((read = fis.read(buffer)) != -1) output.write(buffer, 0, read);
                }
                log("DOWNLOAD", "Sent file: " + downPath);
                break;

            case "DELETE":
                if (parts.length < 3) { output.writeUTF("ERROR: No filename"); break; }
                
                // Block Normal users (Client-side already handles this, but server blocks as backup)
                // Only SUPER users can delete
                if (currentRole.equalsIgnoreCase("normal")) {
                    output.writeUTF("Permission denied: Normal users cannot delete files.");
                    log("DELETE", "BLOCKED: Normal user attempted delete");
                    break;
                }

                String delPath = parts[2];
                File fileDel = new File("server_storage", delPath);
                if (!fileDel.exists()) { output.writeUTF("File not found"); break; }

                if (fileDel.delete()) {
                    output.writeUTF("File deleted");
                    log("DELETE", "Deleted: " + delPath);
                } else {
                    output.writeUTF("Failed to delete");
                }
                break;

            default:
                output.writeUTF("ERROR: Unknown Command");
        }
    }
    // Helper for generating the directory tree
    private void listRecursive(File dir, StringBuilder sb, String indent) {
        if (dir == null || dir.listFiles() == null) return;
        for (File f : dir.listFiles()) {
            if (!f.isDirectory()) {
                sb.append(indent).append(f.getName()).append("\n");
            } else {
                sb.append(indent).append(f.getName()).append(" (DIR)\n");
                listRecursive(f, sb, indent + "  ");
            }
        }
    }
    /**
     *  Server must maintain a log of security and operational actions.
     */
    private void log(String action, String message) {
        String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        String userLabel = (currentUser != null) ? currentUser : "Unknown";
        String logEntry = String.format("[%s] [User: %s] [%s] %s", timestamp, userLabel, action, message);
        System.out.println(logEntry);// Print to server console
        // Save to server_log.txt
        try (FileWriter fw = new FileWriter(LOG_FILE, true); PrintWriter out = new PrintWriter(new BufferedWriter(fw))) {
            out.println(logEntry);
        } catch (IOException e) { System.err.println("Log error: " + e.getMessage()); }
    }

    private void closeConnection() {
        try { if (clientSocket != null) clientSocket.close(); } catch (IOException e) {}
    }
}