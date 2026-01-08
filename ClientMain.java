package Client;

import java.io.File;
import java.io.IOException;
import java.util.Scanner;

public class ClientMain {
    // Network configuration for the multi-threaded server.
    private static final String SERVER_IP = "localhost";
    private static final int SERVER_PORT = 2121;
    // Local root directory for file storage to manage client-side files
    private static final String CLIENT_STORAGE_ROOT = "client_storage";

    public static void main(String[] args) {
        // Ensure local storage exists
        new File(CLIENT_STORAGE_ROOT).mkdirs();
        Scanner scanner = new Scanner(System.in);

        try {
            System.out.println("--- CONNECTING TO SERVER ---");
            FTPConnection connection = new FTPConnection(SERVER_IP, SERVER_PORT);
            
            String sessionKey = null;
            String username = null;
            String userRole = null; 
            
            //Authentication Phase: Required before using any service
            while (sessionKey == null) {
                System.out.print("Username: ");
                username = scanner.next();
                System.out.print("Password: ");
                String password = scanner.next();

                // Send login request to the server
                connection.sendUTF("LOGIN " + username + " " + password);
                String response = connection.readUTF();

                // Success code 200: Server returns session key and user role
                if (response.startsWith("200")) {
                    String[] parts = response.split(" ");
                    sessionKey = parts[1];
                    userRole = parts[2]; 
                    System.out.println("Login Successful!");
                    System.out.println("ROLE: " + userRole.toUpperCase());
                    System.out.println("ACTIVE SESSION KEY: " + sessionKey);
                } else {
                    // Display error message from server
                    System.out.println("Server: " + response);

                    // Terminate if server closes connection
                    if (response.contains("Terminated")) return;
                }
            }

            // Prepare local user directory for file transfers
            File userDir = new File(CLIENT_STORAGE_ROOT, username);
            if (!userDir.exists()) userDir.mkdirs();

            //Command Execution Phase
            // Every action is handled by the handler which attaches the session key
            FTPActionHandler handler = new FTPActionHandler(connection, sessionKey, userDir, userRole);
            boolean running = true;

            while (running) {
                System.out.println("\n--- COMMAND MENU ---");
                System.out.println("Available Commands: LIST | UPLOAD | DOWNLOAD | DELETE | EXIT");
                System.out.print("Enter Command: ");
                
                String choice = scanner.next().toUpperCase();

                switch (choice) {
                    // Security Test Feature: Allows manual key modification to test server resilience
                    case "SET-KEY": // RE-ADDED: Hidden Command for Testing Hijacking
                        System.out.print("Enter manual session-key: ");
                        sessionKey = scanner.next();
                        // Update handler with the new (potentially fake) key
                        handler = new FTPActionHandler(connection, sessionKey, userDir, userRole);
                        System.out.println("Local key updated to: " + sessionKey);
                        break;

                    case "LIST": 
                        handler.listFiles(); 
                        break;

                    case "UPLOAD": 
                        System.out.print("File to upload: ");
                        handler.uploadFile(scanner.next()); 
                        break;

                    case "DOWNLOAD": 
                        System.out.print("File to download: ");
                        handler.downloadFile(scanner.next()); 
                        break;

                    case "DELETE":
                        // Client-side Authorization Check: Only 'Super' clients can DELETE 
                        if (userRole != null && userRole.equalsIgnoreCase("normal")) {
                            System.out.println("Permission denied: Normal users cannot delete files.");
                        } else {
                            System.out.print("File to delete: ");
                            String fileToDelete = scanner.next();
                            handler.deleteFile(fileToDelete); // Forward request to server
                        }
                        break;

                    case "EXIT": 
                        connection.sendUTF("EXIT");
                        running = false; 
                        break;

                    default: 
                        System.out.println("Invalid command.");
                }
            }
            connection.close();

        } catch (IOException e) {
            // Robust Error Handling for connection stability
            System.out.println("Connection Error: " + e.getMessage());
        }
    }
}