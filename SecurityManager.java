package Server;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
/**
 * SecurityManager handles user authentication, session key management,
 * and access control based on user roles for the ZT-FTP server.
 */

public class SecurityManager {
    // Stores user credentials and roles loaded from users.txt
    private final Map<String, UserInfo> userDatabase = new HashMap<>();
    // Maps active session keys to usernames
    private final Map<String, String> activeSessions = new HashMap<>();

    /**
     * Inner class to represent user details securely.
     */
    private static class UserInfo {
        String password;
        String role; 

        UserInfo(String password, String role) {
            this.password = password;
            this.role = role;// "normal" or "super"
        }
    }

    public SecurityManager() {
        // Load the persistent user database upon initialization
        loadUsersFromFile();
    }
    /**
     * Reads credentials from 'users.txt' in the format: username,password,role
     * This simulates a secure backend user database.
     */
    private void loadUsersFromFile() {
        try (BufferedReader reader = new BufferedReader(new FileReader("users.txt"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split(","); 
                if (parts.length == 3) {
                    // Populate the database map with UserInfo objects
                    userDatabase.put(parts[0].trim(), new UserInfo(parts[1].trim(), parts[2].trim().toLowerCase()));
                }
            }
            System.out.println("SecurityManager: Loaded " + userDatabase.size() + " users.");
        } catch (IOException e) {
            System.err.println("Error: Could not read users.txt file!");
        }
    }

    /**
     * Authenticates a user and generates a unique session key.
     * @return A random UUID session key if successful, null otherwise.
     */
    public String authenticate(String username, String password) {
        UserInfo user = userDatabase.get(username);
        if (user != null && user.password.equals(password)) {
            String sessionKey = UUID.randomUUID().toString();
            activeSessions.put(sessionKey, username);
            return sessionKey;
        }
        return null;
    }

    /**
     * Retrieves the role (normal/super) associated with a specific session key.
     * Essential for Authorization checks during file operations.
     */
    public String getUserRole(String sessionKey) {
        String username = activeSessions.get(sessionKey);
        if (username != null) {
            UserInfo user = userDatabase.get(username);
            if (user != null) {
                return user.role;
            }
        }
        return null;
    }

    /**
     * Helper method to get the role of a user by their username.
     */
    public String getRoleByUsername(String username) {
        UserInfo info = userDatabase.get(username);
        return (info != null) ? info.role : null;
    }
    /**
     * Zero-Trust Key Validation:
     * Every command sent by a client must pass through this check.
     * @return true if the session key is active and valid.
     */
    public boolean validateKey(String key) {
        return activeSessions.containsKey(key);
    }
}