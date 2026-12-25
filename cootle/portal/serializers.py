from rest_framework import serializers
from .models import User, Company, Invitation, Notification, Membership, Category, DesignEffort, Mapping, Project, Purpose, ProjectEffort, ProjectEffortLink
from django.conf import settings

class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'email', 'fullname', 'is_verified', 'is_admin', 'is_owner', 'profile_pic']
        extra_kwargs = {
            'email': {'required': True},
            'fullname': {'required': True},
        }

class UserAccessSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['email']
        extra_kwargs = {
            'email': {'required': True},
        }

class UserVerificationSerializer(serializers.ModelSerializer):
    email = serializers.EmailField()
    verification_code = serializers.CharField()
    class Meta:
        model = User
        fields = ['email', 'verification_code']
        extra_kwargs = {
            'email': {'required': True},
            'verification_code': {'required': True},
        }

class UserUpdateSerializer(serializers.ModelSerializer):
    fullname = serializers.CharField(max_length=100, trim_whitespace=True,
                                     error_messages={'blank': 'Please enter your name.',
                                                     'max_length': 'Name must be 100 characters or fewer.'})

    class Meta:
        model = User
        fields = ['fullname', 'profile_pic']

    def validate_fullname(self, value):
        value = ' '.join(value.split())  # collapse repeated / trailing spaces
        if not value:
            raise serializers.ValidationError('Please enter your name.')
        return value

    def update(self, instance, validated_data):
        # Delete the previous picture (local or Cloudinary) when it is replaced or removed.
        if 'profile_pic' in validated_data:
            old = instance.profile_pic
            new = validated_data['profile_pic']
            if old and (not new or old.name != getattr(new, 'name', None)):
                try:
                    old.delete(save=False)
                except Exception:
                    pass
        return super().update(instance, validated_data)

class UserAdminUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['is_admin']

class MembershipAdminUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = Membership
        fields = ['is_admin']

class CompanySerializer(serializers.ModelSerializer):
    class Meta:
        model = Company
        fields = ['id', 'name', 'logo']
        extra_kwargs = {
            'name': {'required': True},
        }

class InvitationSerializer(serializers.ModelSerializer):
    company_name = serializers.CharField(source='company.name', read_only=True)
    invite_email = serializers.CharField(source='invited_by.email', read_only=True)

    class Meta:
        model = Invitation
        fields = ['email', 'company', 'company_name', 'invited_by', 'invite_email', 'created_at']
        read_only_fields = ['company_name', 'invite_email']

class InvitationListSerializer(serializers.ModelSerializer):
    company_name = serializers.CharField(source='company.name', read_only=True)
    invited_by_email = serializers.CharField(source='invited_by.email', read_only=True)
    invited_user_fullname = serializers.SerializerMethodField()
    invited_user_profile_pic = serializers.SerializerMethodField()
    invited_user_id = serializers.SerializerMethodField()
    invited_is_admin = serializers.SerializerMethodField()
    invited_is_owner = serializers.SerializerMethodField()

    class Meta:
        model = Invitation
        fields = ['id', 'email', 'company', 'company_name', 'invited_by', 'invited_by_email', 'created_at', 'accepted', 'accepted_at', 'rejected', 'invited_user_id', 'invited_user_fullname', 'invited_user_profile_pic', 'invited_is_admin', 'invited_is_owner']
        read_only_fields = ['id', 'company_name', 'invited_by_email', 'invited_user_id', 'invited_user_fullname', 'invited_user_profile_pic', 'invited_is_admin', 'invited_is_owner']

    def get_invited_user_fullname(self, obj):
        user = User.objects.filter(email=obj.email).first()
        return user.fullname if user else None

    def get_invited_user_profile_pic(self, obj):
        user = User.objects.filter(email=obj.email).first()
        return f"{settings.BASE_URL}{user.profile_pic.url}" if user and user.profile_pic else None
    
    def get_invited_user_id(self, obj):
        user = User.objects.filter(email=obj.email).first()
        return user.id if user else None
    
    def get_invited_is_admin(self, obj):
        user = User.objects.filter(email=obj.email).first()
        membership = Membership.objects.filter(user=user, company=obj.company).first()
        return membership.is_admin if membership else False
    
    def get_invited_is_owner(self, obj):
        user = User.objects.filter(email=obj.email).first()
        membership = Membership.objects.filter(user=user, company=obj.company).first()
        return membership.is_owner if membership else False


class AcceptEmailInvitationSerializer(serializers.Serializer):
    token = serializers.CharField()
    email = serializers.EmailField()

class AcceptInvitationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Invitation
        fields = ['company']
        extra_kwargs = {
            'company': {'required': True},
        }
    
    def validate(self, data):
        # Add email from context (request user) to validated data
        data['email'] = self.context['request'].user.email
        return data
    

class NotificationSerializer(serializers.ModelSerializer):
    user = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())

    class Meta:
        model = Notification
        fields = ['id', 'user', 'message', 'created_at', 'is_read']

    def create(self, validated_data):
        return Notification.objects.create(**validated_data)
    
class CategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = Category
        fields = ['id', 'name', 'created_at', 'updated_at']
        extra_kwargs = {
            'name': {'required': True},
        }

class DesignEffortSerializer(serializers.ModelSerializer):
    category = serializers.SlugRelatedField(
        queryset=Category.objects.all(),
        slug_field='name',
        required=False
    )
    category_id = serializers.PrimaryKeyRelatedField(
        queryset=Category.objects.all(),
        write_only=True,  # Ensures this field is not included in serialized output
        required=True
    )

    class Meta:
        model = DesignEffort
        fields = ['id', 'title', 'description', 'created_at', 'updated_at', 'category', 'category_id', 'is_archived']
        read_only_fields = ['category', 'is_archived']
        extra_kwargs = {
            'title': {'required': True},
            'category_id': {'required': True},  # Allow category to be optional in input
            'description': {'required': False}
        }

    def create(self, validated_data):
        category_id = validated_data.pop('category_id')
        category = Category.objects.get(id=category_id)
        design_effort = DesignEffort.objects.create(category=category, **validated_data)
        return design_effort

    def update(self, instance, validated_data):
        instance.title = validated_data.get('title', instance.title)
        instance.description = validated_data.get('description', instance.description)
        instance.save()
        return instance


class MappingSerializer(serializers.ModelSerializer):
    design_efforts = serializers.PrimaryKeyRelatedField(
        queryset=DesignEffort.objects.all(),
        many=True,
        required=False
    )

    class Meta:
        model = Mapping
        fields = ['id', 'title', 'description', 'created_at', 'updated_at', 'design_efforts', 'type', 'is_archived']
        read_only_fields = ['id', 'created_at', 'updated_at', 'is_archived']
        extra_kwargs = {
            'title': {'required': True},
            'description': {'required': False},
            'type': {'required': True}
        }

    def create(self, validated_data):
        design_efforts = validated_data.pop('design_efforts', [])
        mapping = Mapping.objects.create(**validated_data)
        mapping.design_efforts.set(design_efforts)
        return mapping

    def update(self, instance, validated_data):
        instance.title = validated_data.get('title', instance.title)
        instance.description = validated_data.get('description', instance.description)
        instance.type = instance.type

        instance.save()
        return instance

class ProjectSerializer(serializers.ModelSerializer):
    class Meta:
        model = Project
        fields = ['id', 'name', 'created_at', 'updated_at']
        extra_kwargs = {
            'name': {'required': True}
        }

class PurposeSerializer(serializers.ModelSerializer):
    desired_outcomes = serializers.PrimaryKeyRelatedField(
        queryset=Mapping.objects.filter(type='OUT'), many=True, required=False
    )
    design_efforts = serializers.PrimaryKeyRelatedField(
        queryset=DesignEffort.objects.all(), many=True, required=False
    )
    project = serializers.PrimaryKeyRelatedField(queryset=Project.objects.all(), required=False)

    class Meta:
        model = Purpose
        fields = ['id', 'user', 'local_id', 'title', 'description', 'project', 'created_at', 'updated_at', 'desired_outcomes', 'design_efforts']
        read_only_fields = ['id', 'user', 'local_id', 'created_at', 'updated_at']
        extra_kwargs = {
            'title': {'required': True},
            'description': {'required': False}
        }

    def create(self, validated_data):
        desired_outcomes = validated_data.pop('desired_outcomes', [])
        design_efforts = validated_data.pop('design_efforts', [])
        purpose = Purpose.objects.create(**validated_data)
        purpose.desired_outcomes.set(desired_outcomes)
        purpose.design_efforts.set(design_efforts)
        return purpose
    
    def update(self, instance, validated_data):
        instance.title = validated_data.get('title', instance.title)
        instance.description = validated_data.get('description', instance.description)
        instance.project = instance.project

        if 'desired_outcomes' in validated_data:
            desired_outcomes = validated_data.pop('desired_outcomes')
            instance.desired_outcomes.set(desired_outcomes)
        
        if 'design_efforts' in validated_data:
            design_efforts = validated_data.pop('design_efforts')
            instance.design_efforts.set(design_efforts)
        
        instance.save()
        return instance

class ProjectEffortLinkSerializer(serializers.ModelSerializer):
    class Meta:
        model = ProjectEffortLink
        fields = ['id', 'link']

class ProjectEffortSerializer(serializers.ModelSerializer):
    outcomes = serializers.PrimaryKeyRelatedField(
        queryset=Mapping.objects.filter(type='OUT'), many=True, required=False
    )
    links = ProjectEffortLinkSerializer(many=True, required=False)
    project = serializers.PrimaryKeyRelatedField(queryset=Project.objects.all(), required=False)
    checked_by = serializers.PrimaryKeyRelatedField(queryset=User.objects.all(), required=False)
    checked_at = serializers.DateTimeField(required=False)

    class Meta:
        model = ProjectEffort
        fields = ['id', 'user', 'project', 'created_at', 'updated_at', 'design_effort', 'outcomes', 'purpose', 'local_id', 'links', 'value_status', 'checked_by', 'checked_at']
        read_only_fields = ['id', 'user', 'local_id', 'created_at', 'updated_at']

    def create(self, validated_data):
        links_data = validated_data.pop('links', [])
        outcomes_data = validated_data.pop('outcomes', [])
        project_effort = ProjectEffort.objects.create(**validated_data)

        # Create related ProjectEffortLink instances
        for link_data in links_data:
            ProjectEffortLink.objects.create(project_effort=project_effort, **link_data)
        for outcome in outcomes_data:
            project_effort.outcomes.add(outcome)
        return project_effort

    def update(self, instance, validated_data):
        links_data = validated_data.pop('links', None)
        outcomes_data = validated_data.pop('outcomes', None)
        instance.design_effort = validated_data.get('design_effort', instance.design_effort)
        instance.purpose = validated_data.get('purpose', instance.purpose)
        instance.value_status = validated_data.get('value_status', instance.value_status)
        instance.checked_by = validated_data.get('checked_by', instance.checked_by)
        instance.checked_at = validated_data.get('checked_at', instance.checked_at)
        instance.save()

        # Update links if provided
        if links_data is not None:
            instance.links.all().delete()
            for link_data in links_data:
                ProjectEffortLink.objects.create(project_effort=instance, **link_data)
        
        if outcomes_data is not None:
            instance.outcomes.set(outcomes_data)

        return instance