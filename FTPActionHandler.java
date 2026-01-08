package Client;

import java.io.File;
import java.io.IOException;

public class FTPActionHandler {
    private FTPConnection connection;
    private String sessionKey;// Required for every command verification
    private File userStorageDir; // Local directory for this specific client
    private String userRole; // Used for client-side authorization checks

    public FTPActionHandler(FTPConnection connection, String sessionKey, File userStorageDir, String userRole) {
        this.connection = connection;
        this.sessionKey = sessionKey;
        this.userStorageDir = userStorageDir;
        this.userRole = userRole;
    }

    /**
     * Requests a list of files available on the server for the authenticated user.
     * Attaches the session key for server-side validation.
     */

    public void listFiles() throws IOException {
        connection.sendUTF("LIST " + sessionKey);
        System.out.println("\n--- SERVER FILES ---");
        System.out.println(connection.readUTF());
        System.out.println("--------------------\n");
    }

    /**
     * Handles the UPLOAD command logic.
     * Validates local file existence before initiating the Zero-Trust handshake[cite: 5].
     */

    public void uploadFile(String filename) throws IOException {
        File file = new File(userStorageDir, filename);

        // Client-side validation to prevent malformed requests
        if (!file.exists()) {
            System.out.println("Error: File not found in " + userStorageDir.getPath());
            return;
        }
        // Protocol format: UPLOAD <sessionKey> <filename>
        connection.sendUTF("UPLOAD " + sessionKey + " " + filename);
        String response = connection.readUTF();

        // 200 OK: Server has validated the session key and is ready to receive bytes
        if (response.contains("200")) {
            System.out.println("Server ready. Uploading " + file.length() + " bytes...");
            connection.sendLong(file.length()); 
            connection.sendFileBytes(file);     
            System.out.println(connection.readUTF()); 
        } else {
            System.out.println("Server Error: " + response);
        }
    }

    /**
     * Handles the DOWNLOAD command logic
     * Attaches the session key to verify permissions before the server releases data.
     */

    public void downloadFile(String filename) throws IOException {
        connection.sendUTF("DOWNLOAD " + sessionKey + " " + filename);
        String response = connection.readUTF();

        // 200 OK: Server has authorized the download
        if (response.contains("200")) {
            long size = connection.readLong();
            System.out.println("Downloading " + filename + " (" + size + " bytes)...");

            String cleanName = new File(filename).getName();
            File fileToSave = new File(userStorageDir, cleanName);
            
            if (fileToSave.exists()) {
                int count = 1;
                String name = cleanName;
                String base = name.contains(".") ? name.substring(0, name.lastIndexOf('.')) : name;
                String ext = name.contains(".") ? name.substring(name.lastIndexOf('.')) : "";
                while (fileToSave.exists()) {
                    fileToSave = new File(userStorageDir, base + "_" + count + ext);
                    count++;
                }
            }

            connection.receiveFileBytes(fileToSave, size);
            System.out.println("Saved to: " + fileToSave.getAbsolutePath());
        } else {
            System.out.println("Server Error: " + response);
        }
    }

    /**
     * Handles the DELETE command logic
     * Implements strict role-based access control (RBAC).
     */

    public void deleteFile(String filename) throws IOException {
        // Double-check for safety
        if (userRole != null && userRole.equalsIgnoreCase("normal")) {
            System.out.println("Permission denied: Normal users cannot delete files.");
            return;
        }

        // Forward request only if client-side check passes; server will validate again
        connection.sendUTF("DELETE " + sessionKey + " " + filename);
        System.out.println(connection.readUTF());
    }
}