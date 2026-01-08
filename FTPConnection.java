package Client;

import java.io.*;
import java.net.Socket;

public class FTPConnection {
    private Socket socket;
    private DataInputStream input;
    private DataOutputStream output;


    /**
     * Initializes the TCP connection to the server.
     * @paramip The server's IP address.
     * @param port The port the server is listening on.
     */
    public FTPConnection(String ip, int port) throws IOException {
        this.socket = new Socket(ip, port);
        this.input = new DataInputStream(socket.getInputStream());
        this.output = new DataOutputStream(socket.getOutputStream());
    }

    /**
     * Sends a UTF-encoded string to the server.
     * Used for commands like LOGIN, LIST, and DELETE.
     */
    public void sendUTF(String msg) throws IOException {
        output.writeUTF(msg);
        output.flush();
    }

    /**
     * Reads a UTF-encoded string response from the server.
     * Essential for receiving authentication status and error messages.
     */
    public String readUTF() throws IOException {
        return input.readUTF();
    }
    /**
     * Sends a long value, typically used to communicate file size during UPLOAD.
     */
    public void sendLong(long num) throws IOException {
        output.writeLong(num);
    }

    /**
     * Reads a long value, typically used to determine the size of a DOWNLOAD.
     */
    public long readLong() throws IOException {
        return input.readLong();
    }

    /**
     * Transfers raw file bytes from the client storage to the server.
     * Implements a buffered approach for resilient and efficient UPLOAD.
     */
    public void sendFileBytes(File file) throws IOException {
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] buffer = new byte[4096];
            int bytesRead;
            while ((bytesRead = fis.read(buffer)) != -1) {
                output.write(buffer, 0, bytesRead);
            }
            output.flush();
        }
    }

    /**
     * Receives raw file bytes from the server and writes them to a local file.
     * Used during the DOWNLOAD process to ensure data integrity.
     * @param destination The local file to save data into.
     * @param size The total number of bytes expected from the server.
     */

    public void receiveFileBytes(File destination, long size) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(destination)) {
            byte[] buffer = new byte[4096];
            long totalRead = 0;
            while (totalRead < size) {
                // Ensure we don't read more than the specified file size
                int bytesToRead = (int) Math.min(buffer.length, size - totalRead);
                int read = input.read(buffer, 0, bytesToRead);
                if (read == -1) break; // End of stream reached unexpectedly
                fos.write(buffer, 0, read);
                totalRead += read;
            }
        }
    }

    public void close() throws IOException {
        if (socket != null) socket.close();
    }
}