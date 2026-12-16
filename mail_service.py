"""Email delivery helper for RentNest OTP verification."""
import os
import smtplib
from email.message import EmailMessage


def send_otp_email(recipient, otp):
    host = os.getenv("MAIL_SERVER", "smtp.gmail.com")
    port = int(os.getenv("MAIL_PORT", "587"))
    sender = os.getenv("MAIL_USERNAME", "prasannatalla18@gmail.com")
    password = os.getenv("MAIL_PASSWORD", "ouno gbke cchm qgql")
    if not sender or not password:
        raise RuntimeError("Email is not configured. Set MAIL_USERNAME and MAIL_PASSWORD in backend/.env.")
    message = EmailMessage()
    message["Subject"] = "Your RentNest email verification code"
    message["From"] = os.getenv("MAIL_FROM", sender)
    message["To"] = recipient
    message.set_content(
        f"Your RentNest verification code is {otp}.\n\n"
        "This code expires in 5 minutes. Do not share it with anyone.\n"
        "If you did not request this code, you can ignore this email."
    )
    with smtplib.SMTP(host, port, timeout=20) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        smtp.login(sender, password)
        smtp.send_message(message)
