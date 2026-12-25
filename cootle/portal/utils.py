from django.core.mail import send_mail, EmailMessage
from django.conf import settings
from email.mime.image import MIMEImage
from django.template.loader import render_to_string
from datetime import datetime, timedelta
from dateutil.relativedelta import relativedelta
from django.utils import timezone
import os
import json
from pathlib import Path
from .models import Company, Mapping, DesignEffort, Category

def _local_logo_path(logo):
    """Return True if the logo is a file on local disk (not on cloud storage)."""
    try:
        return os.path.isfile(logo.path)
    except (NotImplementedError, ValueError):
        return False

def send_verification_email(email, code):
    subject = 'Your Verification Code'
    message = f'Your verification code is {code}'
    email_from = settings.EMAIL_HOST_USER
    recipient_list = [email]
    send_mail(subject, message, email_from, recipient_list)

def send_login_email(email, code):
    subject = 'Your Login Code'
    message = f'Your login code is {code}'
    email_from = settings.EMAIL_HOST_USER
    recipient_list = [email]
    send_mail(subject, message, email_from, recipient_list)

def send_invitation_email(invitation):
    subject = 'You are invited to join a company'
    frontend_url = f'{settings.FRONTEND_URL}/signup'
    message = render_to_string('invitation_email.html', {
        'frontend_url': frontend_url,
        'company_name': invitation.company.name,
        'company_logo_url': invitation.company.logo.url if invitation.company.logo else None
    })
    
    from_email = settings.EMAIL_HOST_USER
    recipient_list = [invitation.email]
    
    email = EmailMessage(subject, message, from_email, recipient_list)
    email.content_subtype = 'html'  # Set the content to HTML

    # Attach the company logo if it exists and is accessible
    if invitation.company.logo and _local_logo_path(invitation.company.logo):
        try:
            with open(invitation.company.logo.path, 'rb') as logo:
                mime_logo = MIMEImage(logo.read())
                mime_logo.add_header('Content-ID', '<company_logo>')
                email.attach(mime_logo)
        except IOError:
            # Log an error or handle it as needed
            pass

    email.send()

def send_invitation_message(invitation):
    subject = 'You were invited to join a company'
    message = render_to_string('invitation_message.html', {
        'company_name': invitation.company.name,
        'company_logo_url': invitation.company.logo.url if invitation.company.logo else None
    })

    from_email = settings.EMAIL_HOST_USER
    recipient_list = [invitation.email]

    email = EmailMessage(subject, message, from_email, recipient_list)
    email.content_subtype = 'html'  # Set the content to HTML

    # Attach the company logo if it exists and is accessible
    if invitation.company.logo and _local_logo_path(invitation.company.logo):
        try:
            with open(invitation.company.logo.path, 'rb') as logo:
                mime_logo = MIMEImage(logo.read())
                mime_logo.add_header('Content-ID', '<company_logo>')
                email.attach(mime_logo)
        except IOError:
            # Log an error or handle it as needed
            pass
def load_default_mappings(company):
    """
    Load default mappings from a JSON file and create them in the database if they do not exist.
    """
    json_file_path = Path(__file__).resolve().parent / 'default_mappings.json'
    
    with open(json_file_path, 'r') as file:
        data = json.load(file)

    # Create default categories
    default_categories = data.get("default_categories", [])
    category_mapping = {}
    
    for category_data in default_categories:
        name = category_data.get('name')
        category, created = Category.objects.get_or_create(
            company=company,
            name=name
        )
        category_mapping[name] = category

    # Create default design efforts
    default_design_efforts = data.get("default_design_efforts", [])
    
    for effort_data in default_design_efforts:
        title = effort_data.get('title')
        description = effort_data.get('description')
        category_name = effort_data.get('category')
        category = category_mapping.get(category_name)
        
        if category:
            DesignEffort.objects.get_or_create(
                company=company,
                category=category,
                title=title,
                description=description
            )

    # Create default mappings
    default_mappings = data.get("default_mappings", [])
    
    for mapping_data in default_mappings:
        title = mapping_data.get('title')
        description = mapping_data.get('description')
        mapping_type = mapping_data.get('type')
        design_effort_titles = mapping_data.get('design_efforts', [])

        # Check if the mapping already exists
        if not Mapping.objects.filter(company=company, title=title, type=mapping_type).exists():
            # Create the mapping
            mapping = Mapping.objects.create(
                company=company,
                title=title,
                description=description,
                type=mapping_type
            )
            
            # Associate design efforts if any
            if design_effort_titles:
                for effort_title in design_effort_titles:
                    try:
                        effort = DesignEffort.objects.get(company=company, title=effort_title)
                        mapping.design_efforts.add(effort)
                    except DesignEffort.DoesNotExist:
                        print(f"Design effort '{effort_title}' does not exist for the company '{company}'.")

            mapping.save()


def get_date_range(period, offset=0, year=None):
        now = timezone.now()
        if year:
            if year != timezone.now().year:
                now = datetime(year=year, month=1, day=1)
            else:
                now = datetime(year=year, month=now.month, day=now.day)

        if period == 'weekly':
            # Calculate the start of the week for the provided date
            start_of_week = now - timedelta(days=now.weekday())
            # Adjust based on the offset
            start_date = start_of_week - timedelta(weeks=offset)
            end_date = start_date + timedelta(days=6)
        elif period == 'monthly':
            # Calculate the start of the month for the provided date
            start_of_month = now.replace(day=1)
            # Adjust based on the offset
            start_date = start_of_month - relativedelta(months=offset)
            end_date = (start_date + relativedelta(months=1)) - timedelta(days=1)
        elif period == 'quarterly':
            # Calculate the current quarter and start of the quarter for the provided date
            current_quarter = (now.month - 1) // 3 + 1
            start_of_quarter = datetime(now.year, 3 * current_quarter - 2, 1)
            # Adjust based on the offset
            start_date = start_of_quarter - relativedelta(months=3 * offset)
            end_date = (start_date + relativedelta(months=3)) - timedelta(days=1)
        else:
            start_date = None
            end_date = None
        return start_date, end_date