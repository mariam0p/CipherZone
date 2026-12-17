CipherZone

An Application for Symmetric and Asymmetric Encryption

1. Project Overview

CipherZone is an educational web project that aims to explain how symmetric and asymmetric encryption work through a practical application that allows users to experiment with encryption and decryption operations and understand the difference between the two methods.

The project combines the theoretical and practical aspects of encryption concepts and helps users understand how to protect data using modern encryption algorithms.

2. Project Objectives

- Explain the concepts of symmetric and asymmetric encryption.
- Practically implement the AES algorithm.
- Practically implement the RSA algorithm.
- Explain the concept of hybrid encryption.
- Allow users to experiment with text encryption and decryption through a web interface.

3. Technologies Used

- HTML: Building the structure of the website pages.
- CSS: Styling and designing the interface.
- JavaScript: Handling interactions and sending requests to the server.
- PHP: Processing encryption and decryption operations.
- OpenSSL: Providing encryption functions and key management.

4. Encryption Algorithms Used

First: AES-256-GCM

The project uses the AES algorithm for symmetric encryption, where the same key is used to encrypt and decrypt data.

The implementation uses:

- A 256-bit key size.
- GCM mode of operation.
- Randomly generated Salt and IV.
- Key derivation using PBKDF2.

GCM mode provides encryption and data integrity verification through an Authentication Tag.

Second: RSA-2048

The project uses the RSA algorithm for asymmetric encryption, which relies on a pair of keys:

- Public Key.
- Private Key.

RSA is implemented with a 2048-bit key size and OAEP padding.

Third: Hybrid Encryption

The project supports hybrid encryption, which combines AES and RSA.

Data is encrypted using AES, and then the AES key is protected using the RSA public key.

This method combines the speed of symmetric encryption with the key exchange capabilities of asymmetric encryption.

5. Project Features

- Arabic interface supporting Right-to-Left (RTL) text direction.
- Encryption and decryption operations.
- RSA key generation.
- AES-256-GCM encryption.
- RSA-2048 OAEP encryption.
- Hybrid encryption support.
- Verification of encrypted data integrity during decryption using GCM.

6. Project File Structure

File| Description
index.php| The main page and user interface.
aes.php| Symmetric encryption functions using AES.
rsa.php| Asymmetric and hybrid encryption functions using RSA.
inc.php| Shared functions and helper settings.
style.css| Interface styling and design.
script.js| Handling interface interactions and sending requests to the server.
README.md| Project documentation and setup instructions.

7. System Requirements

To run the project locally, you need:

- Windows or any operating system that supports PHP.
- XAMPP.
- A PHP version that supports OpenSSL.
- The OpenSSL extension enabled in PHP.

8. How to Run the Project

1. Install XAMPP and start Apache.
2. Copy the project folder into the "htdocs" directory inside the XAMPP installation path.
3. Make sure OpenSSL is enabled in the PHP configuration.
4. Open the browser.
5. Enter the following address:

"http://localhost/CipherZone_New/"

6. The main project interface will appear, and you can start experimenting with encryption and decryption operations.

9. Conclusion

CipherZone is a practical application of symmetric and asymmetric encryption concepts. It demonstrates how AES, RSA, and hybrid encryption can be used to protect data by combining theoretical concepts with practical implementation in an interactive web environment.

---

Project Name: CipherZone
Topic: Symmetric and Asymmetric Encryption
Main Programming Language: PHP
Prepared by: Mariam Al Salman