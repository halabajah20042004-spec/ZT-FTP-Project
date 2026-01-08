Zero-trust File Transfer Protocol (ZT-FTP)
1. Group Members
    Ahmad Hassouneh
    /Hala Abu Bajeh 

2. General Description
This project implements a multi-threaded client-server file-sharing application using Java TCP sockets. The system follows a Zero-Trust security model, where the server validates every client request, enforces strict access controls, and handles malformed inputs without crashing.

3. Core Features
The system supports the following commands, each requiring a valid session key:

UPLOAD: Transfers a file from the client’s local storage to the server.
DOWNLOAD: Transfers a file from the server to the client's local storage.
LIST: Displays the files available on the server based on the user's role.
DELETE: Removes a specified file from the server.

4. Security Implementation (Zero-Trust)

Authentication: Users must provide a username and password (stored in users.txt) to gain access.

Session Keys: Upon successful login, the server issues a UUID-based session key. This key must be sent with every subsequent command for verification.

Role-Based Access Control (RBAC):
    Normal Client: Restricted to their own folder within server_storage/.
    Super Client: Can access and manage files across all user folders.

Connection Termination: If a client provides an incorrect session key three times consecutively, the server logs the event and terminates the connection.

Logging: All security-relevant events (logins, deletions, unauthorized attempts) are recorded in server_log.txt.

5. How to Setup, Compile, and Run (VS Code)
Follow these steps to set up the project environment in Visual Studio Code:

Install JDK: Ensure the Java Development Kit (JDK) is installed and configured in your VS Code environment.

Create Project Folder: Go to File -> Open Folder and create a new project directory (e.g., NP_Project).

Create Source Folder: Inside your project folder, create a folder named src.

Setup Packages: Inside the src folder, create two sub-folders to act as your packages:

src/Client

src/Server

Create User Database: Create a file named users.txt directly in the root project folder (the main folder, not inside src). Add your users using the format: username,password,role.

Add Server Codes: Create 3 Java files inside the src/Server folder and paste the corresponding code into each:

ZTFTPServer.java

ClientHandler.java

SecurityManager.java

Add Client Codes: Create 3 Java files inside the src/Client folder and paste the corresponding code into each:

ClientMain.java

FTPActionHandler.java

FTPConnection.java

Run the Server: Run the ZTFTPServer.java file first. At runtime, the code will automatically generate a folder called server_storage in your main project directory.

Run the Client: Run the ClientMain.java file. At runtime, the code will automatically generate a folder called client_storage in your main project directory.

User Initialization: Once a user successfully logs in, the system will automatically create a dedicated sub-directory for that specific user inside client_storage.

Testing Commands:

Create or paste .txt files into your specific user folder within client_storage to test the UPLOAD command.

Note: When a client uploads a file from their local directory, it will be securely stored on the server inside server_storage/[username].

