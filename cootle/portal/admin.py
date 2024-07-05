from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import User
from django.db import transaction
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _
from django import forms
from .models import Membership, Company, Invitation, Notification, DesignEffort, Mapping, Project, Purpose, ProjectEffort, ProjectEffortLink
from .forms import PurposeAdminForm, ProjectEffortAdminForm


class CustomUserAdmin(UserAdmin):
    model = User
    list_display = ['username', 'email', 'is_verified', 'is_admin', 'is_owner']
    fieldsets = UserAdmin.fieldsets + (
        (None, {'fields': ('is_verified', 'is_admin', 'is_owner')}),
    )

admin.site.register(User, CustomUserAdmin)
admin.site.register(Company)
admin.site.register(Membership)
admin.site.register(Invitation)
admin.site.register(Notification)
admin.site.register(DesignEffort)
admin.site.register(Mapping)
admin.site.register(Project)

@admin.register(Purpose)
class PurposeAdmin(admin.ModelAdmin):
    list_display = ('title', 'user', 'project', 'created_at', 'updated_at')
    search_fields = ('title', 'user__username', 'project__name')
    filter_horizontal = ('desired_outcomes', 'design_efforts')
    form = PurposeAdminForm

class OutcomesFilter(admin.SimpleListFilter):
    title = _('outcomes')
    parameter_name = 'outcomes'

    def lookups(self, request, model_admin):
        outcomes = Mapping.objects.filter(type='OUT')
        return [(outcome.id, outcome.title) for outcome in outcomes]

    def queryset(self, request, queryset):
        if self.value():
            return queryset.filter(outcomes__id__exact=self.value())
        return queryset

class ProjectEffortAdminForm(forms.ModelForm):
    class Meta:
        model = ProjectEffort
        fields = '__all__'

class ProjectEffortLinkInline(admin.TabularInline):
    model = ProjectEffortLink
    extra = 1  # Number of extra inline forms to display

class ProjectEffortAdmin(admin.ModelAdmin):
    list_display = ('user', 'project', 'design_effort', 'display_outcomes', 'purpose', 'local_id')
    search_fields = ('user__username', 'project__name', 'design_effort__title', 'purpose__title')
    list_filter = ('project', 'design_effort', 'purpose', OutcomesFilter)
    form = ProjectEffortAdminForm
    inlines = [ProjectEffortLinkInline]

    def display_outcomes(self, obj):
        return ", ".join([outcome.title for outcome in obj.outcomes.all()])
    display_outcomes.short_description = 'Outcomes'

    def get_search_results(self, request, queryset, search_term):
        queryset, use_distinct = super().get_search_results(request, queryset, search_term)
        try:
            search_terms = search_term.split()
            for term in search_terms:
                if term.isdigit():
                    # Add additional search term matching for related fields
                    queryset |= self.model.objects.filter(outcomes__title__icontains=term)
        except ValueError:
            pass
        return queryset, use_distinct


# Register the ProjectEffort model with the ProjectEffortAdmin class
admin.site.register(ProjectEffort, ProjectEffortAdmin)

def assign_company(user, company, is_admin=False, is_owner=False):
    # Check if the user is already an admin in any company
    # if is_admin and Membership.objects.filter(user=user, is_admin=True).exists():
    #     raise ValidationError('A user can only be an admin for one company.')

    with transaction.atomic():
        # Create the membership record
        Membership.objects.create(user=user, company=company, is_admin=is_admin, is_owner=is_owner)
        if is_admin:
            # Update the user to reflect the admin status
            user.is_owner = True
            user.save()
        if is_owner:
            # Update the user to reflect the owner status
            user.is_owner = True
            user.save()