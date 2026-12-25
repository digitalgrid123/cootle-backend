"""
Django email backend that sends through Brevo's HTTPS API.

Used in production because many hosts (e.g. Render's free tier) block
outbound SMTP ports. Enabled automatically when BREVO_API_KEY is set.
"""
import base64
import json
import logging
import urllib.error
import urllib.request
from email.utils import parseaddr

from django.conf import settings
from django.core.mail.backends.base import BaseEmailBackend

logger = logging.getLogger(__name__)

BREVO_URL = 'https://api.brevo.com/v3/smtp/email'


class BrevoEmailBackend(BaseEmailBackend):
    def send_messages(self, email_messages):
        sent = 0
        for message in email_messages:
            try:
                self._send(message)
                sent += 1
            except Exception:
                logger.exception('Brevo: failed to send email to %s', message.to)
                if not self.fail_silently:
                    raise
        return sent

    def _send(self, message):
        name, addr = parseaddr(message.from_email or settings.DEFAULT_FROM_EMAIL)
        payload = {
            'sender': {'email': addr, 'name': name or settings.EMAIL_SENDER_NAME},
            'to': [{'email': parseaddr(to)[1]} for to in message.to],
            'subject': message.subject,
        }
        if message.cc:
            payload['cc'] = [{'email': parseaddr(a)[1]} for a in message.cc]
        if message.bcc:
            payload['bcc'] = [{'email': parseaddr(a)[1]} for a in message.bcc]

        html = None
        if getattr(message, 'content_subtype', 'plain') == 'html':
            html = message.body
        for alt_content, mimetype in getattr(message, 'alternatives', []) or []:
            if mimetype == 'text/html':
                html = alt_content
        if html:
            payload['htmlContent'] = html
        if not html or message.content_subtype != 'html':
            payload['textContent'] = message.body

        attachments = []
        for att in message.attachments:
            if isinstance(att, tuple):
                filename, content, _ = att
                if isinstance(content, str):
                    content = content.encode()
                attachments.append({'name': filename,
                                    'content': base64.b64encode(content).decode()})
        if attachments:
            payload['attachment'] = attachments

        req = urllib.request.Request(
            BREVO_URL,
            data=json.dumps(payload).encode(),
            headers={
                'api-key': settings.BREVO_API_KEY,
                'accept': 'application/json',
                'content-type': 'application/json',
            },
            method='POST',
        )
        try:
            with urllib.request.urlopen(req, timeout=settings.EMAIL_TIMEOUT) as resp:
                resp.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f'Brevo API error {e.code}: {e.read().decode(errors="replace")}') from e
