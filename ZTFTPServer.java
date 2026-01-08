package Server;

import java.io.File;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * Main Server class for the Zero-Trust File Transfer Protocol (ZT-FTP).
 * This server is designed to be multi-threaded and resilient to malicious inputs.
 */
public class ZTFTPServer {
    private static final int PORT = 2121;// Port defined for the FTP service 
    public static final String STORAGE_ROOT = "server_storage";// Root directory where all client folders and files are stored

    // SecurityManager handles authentication, session keys, and access control
    private static SecurityManager securityManager;
    
    public static void main(String[] args)  {
        // Initialize the security layer (Zero-Trust enforcement)
        securityManager = new SecurityManager();
        // Ensure the server storage root exists
        new File(STORAGE_ROOT).mkdirs();

        try {
            // Create a ServerSocket to listen for incoming client connections
            ServerSocket serverSocket = new ServerSocket(PORT);
            System.out.println("--- ZFTP SERVER listening on port " + PORT + " ---");

            // Infinite loop to accept multiple clients (Multi-threaded requirement)
            while (true) {
                // Wait for a new client connection
                Socket clientSocket = serverSocket.accept();

                /* * Create a new ClientHandler thread for every connected client.
                 * This ensures the server can handle multiple sessions at once.
                 * The securityManager is shared to validate session keys across threads.
                 */
                ClientHandler thread = new ClientHandler(clientSocket, securityManager);
                thread.start();
            }

        } catch (Exception e) {
            System.err.println("Server error: " + e.getMessage());
            e.printStackTrace();
        }
    }
}