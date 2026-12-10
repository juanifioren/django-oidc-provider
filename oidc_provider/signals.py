from django.dispatch import Signal

user_accept_consent = Signal()
user_decline_consent = Signal()
authorization_granted = Signal()
token_issued = Signal()
