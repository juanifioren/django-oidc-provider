.. _templates:

Templates
#########

Add your own templates files inside a folder named ``templates/oidc_provider/``.
You can copy the sample html files here and customize them with your own style.

authorize.html
==============
::

    <h1>Request for Permission</h1>

    <p>Client <strong>{{ client.name }}</strong> would like to access this information of you ...</p>

    <form method="post" action="{% url 'oidc_provider:authorize' %}">

        {% csrf_token %}

        {{ hidden_inputs }}

        <ul>
        {% for scope in scopes %}
            <li><strong>{{ scope.name }}</strong><br><i>{{ scope.description }}</i></li>
        {% endfor %}
        </ul>

        <input type="submit" value="Decline" />
        <input name="allow" type="submit" value="Authorize" />

    </form>

Keep ``{% csrf_token %}`` and ``{{ hidden_inputs }}`` inside the form. The authorize endpoint accepts authorization requests by POST too (OIDC Core 3.1.2.1), and it uses the fields of this form to tell a consent submission apart from a new authorization request. When ``CsrfViewMiddleware`` is enabled, consent submissions are checked for a valid CSRF token.

error.html
==========
::

    <h3>{{ error }}</h3>
    <p>{{ description }}</p>

You can also customize paths to your custom templates by putting them in ``OIDC_TEMPLATES`` in the settings.

The following contexts will be passed to the ``authorize`` and ``error`` templates respectively::

    # For authorize template
    {
        'client': 'an instance of Client for the auth request',
        'hidden_inputs': 'a rendered html with all the hidden inputs needed for AuthorizeEndpoint',
        'params': 'a dict containing the params in the auth request',
        'scopes': 'a list of scopes'
    }

    # For error template
    {
        'error': 'string stating the error',
        'description': 'string stating description of the error'
    }

form_post.html
==============

Used when the client sends ``response_mode=form_post`` (`OAuth 2.0 Form Post Response Mode <https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html>`_). Instead of a redirect, the authorization response (or error) is sent to the ``redirect_uri`` in a form that submits itself with JavaScript, with a button for browsers without it. It gets this context::

    {
        'redirect_uri': 'the redirect_uri of the request, the form action',
        'params': 'a list of (name, value) pairs for the hidden inputs'
    }

Don't add ``{% csrf_token %}`` to this form: it's posted to the client, which must not get the provider's CSRF token. If you set a Content Security Policy that blocks inline scripts, users will need to press the button.

end_session_prompt.html
=======================

Read more at :doc:`Session Management > Logout consent prompt </sections/sessionmanagement>` section.

end_session_completed.html
==========================

Read more at :doc:`Session Management > Other scenarios <../sections/sessionmanagement>` section.

end_session_failed.html
=======================

Read more at :doc:`Session Management > Other scenarios <../sections/sessionmanagement>` section.

end_session_frontchannel.html
=============================

Shown after the logout when the user logged in to clients with a Front-Channel Logout URI. It loads each URI in a hidden iframe and then goes to the ``post_logout_redirect_uri`` with a script, with a link for browsers without JavaScript. It gets this context::

    {
        'logout_uris': 'the Front-Channel Logout URIs to load',
        'next_page': 'where to go after, or None',
        'client': 'the client that started the logout, or None'
    }

If you override it, keep the iframes. Read more at :doc:`Session Management > Front-Channel Logout <../sections/sessionmanagement>`.
