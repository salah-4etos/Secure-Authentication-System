import pyotp
import qrcode
import os

def generate_totp_secret():
    """Generate a random Base32 secret key for 2FA[cite: 40, 96]."""
    return pyotp.random_base32()

def save_qrcode_static(secret, username):
    """Generate a QR code image and save it locally in the static/qrcodes folder[cite: 41, 97]."""
    # Create the TOTP provisioning URI
    totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, 
        issuer_name="SecureAuth2026"
    )
    
    # Ensure the static/qrcodes directory exists [cite: 82, 84]
    folder_path = os.path.join('static', 'qrcodes')
    if not os.path.exists(folder_path):
        os.makedirs(folder_path)
    
    # Define a unique filename for the user
    file_name = f"qr_{username}.png"
    file_path = os.path.join(folder_path, file_name)
    
    # Generate and save the QR code image [cite: 42, 98]
    img = qrcode.make(totp_uri)
    img.save(file_path)
    
    # Return the relative path for use in HTML templates
    return f"qrcodes/{file_name}"