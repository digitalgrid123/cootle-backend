from django.core.mail import EmailMultiAlternatives
from django.conf import settings
from django.template.loader import render_to_string
from datetime import datetime, timedelta
from dateutil.relativedelta import relativedelta
from django.utils import timezone
import os
import json
from pathlib import Path
from .models import Company, Mapping, DesignEffort, Category

def _email_context(**extra):
    from urllib.parse import urlparse
    ctx = {
        'frontend_url': settings.FRONTEND_URL,
        'frontend_host': urlparse(settings.FRONTEND_URL).netloc or settings.FRONTEND_URL,
        # Email images are served by the frontend (Vercel) from public/assets/images/email/
        'asset_base': f'{settings.FRONTEND_URL}/assets/images/email',
    }
    ctx.update(extra)
    return ctx

def _send_html_email(subject, template, context, text, recipient):
    html = render_to_string(template, _email_context(**context))
    email = EmailMultiAlternatives(subject, text, settings.DEFAULT_FROM_EMAIL, [recipient])
    email.attach_alternative(html, 'text/html')
    email.send()

def _logo_url(company):
    """Absolute logo URL usable in an email, or None (local /media paths aren't reachable)."""
    if not company.logo:
        return None
    try:
        url = company.logo.url
    except ValueError:
        return None
    return url if url.startswith('http') else None

def send_verification_email(email, code):
    _send_html_email(
        'Your Cootle verification code',
        'emails/verification_code.html',
        {'code': code, 'action_url': f'{settings.FRONTEND_URL}/signup'},
        f'Welcome to Cootle!\n\nYour verification code is {code}\n\n'
        "If you didn't request this email, you can safely ignore it.",
        email,
    )

def send_login_email(email, code):
    _send_html_email(
        'Your Cootle login code',
        'emails/login_code.html',
        {'code': code, 'action_url': f'{settings.FRONTEND_URL}/login'},
        f'Your Cootle login code is {code}\n\n'
        "If you didn't try to log in, you can safely ignore this email.",
        email,
    )

def send_invitation_email(invitation):
    company = invitation.company
    action_url = f'{settings.FRONTEND_URL}/signup'
    _send_html_email(
        f"You're invited to join {company.name} on Cootle",
        'invitation_email.html',
        {'company_name': company.name, 'company_logo_url': _logo_url(company), 'action_url': action_url},
        f"You've been invited to join {company.name} on Cootle.\n\n"
        f'Create your account to accept the invitation: {action_url}',
        invitation.email,
    )

def send_invitation_message(invitation):
    company = invitation.company
    action_url = f'{settings.FRONTEND_URL}/login'
    _send_html_email(
        f"You're invited to join {company.name} on Cootle",
        'invitation_message.html',
        {'company_name': company.name, 'company_logo_url': _logo_url(company), 'action_url': action_url},
        f"You've been invited to join {company.name} on Cootle.\n\n"
        f'Log in to accept or decline the invitation: {action_url}',
        invitation.email,
    )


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