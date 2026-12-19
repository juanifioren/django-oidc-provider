.. _sessionmanagement:

Session Management
##################

The `OpenID Connect Session Management 1.0 <https://openid.net/specs/openid-connect-session-1_0.html>`_ specification complements the core specification by defining how to monitor the End-User's login status at the OpenID Provider on an ongoing basis so that the Relying Party can log out an End-User who has logged out of the OpenID Provider.


Setup
=====

Somewhere in your Django ``settings.py``::

    MIDDLEWARE_CLASSES = [
        ...
        'oidc_provider.middleware.SessionManagementMiddleware',
    ]

    OIDC_SESSION_MANAGEMENT_ENABLE = True


If you're in a multi-server setup, you might also want to add ``OIDC_UNAUTHENTICATED_SESSION_MANAGEMENT_KEY`` to your settings and set it to some random but fixed string. While authenticated clients have a session that can be used to calculate the browser state, there is no such thing for unauthenticated clients. Hence this value. By default a value is generated randomly on startup, so this will be different on each server. To get a consistent value across all servers you should set this yourself.


RP-Initiated Logout
===================

An RP can notify the OP that the End-User has logged out of the site, and might want to log out of the OP as well. In this case, the RP, after having logged the End-User out of the RP, redirects the End-User's User Agent to the OP's logout endpoint URL.

This URL is normally obtained via the ``end_session_endpoint`` element of the OP's Discovery response.

Parameters that are passed as query parameters in the logout request:

* ``id_token_hint``
    RECOMMENDED. Previously issued ID Token passed to the logout endpoint as a hint about the End-User's current authenticated session with the Client.
* ``post_logout_redirect_uri``
    OPTIONAL. URL to which the RP is requesting that the End-User's User Agent be redirected after a logout has been performed.
    
    The value must be a valid, encoded URL that has been registered in the list of "Post Logout Redirect URIs" in your Client (RP) page. The user is only redirected when it's sent with a valid ``id_token_hint``. Without it, the user sees the logged-out page.
* ``state``
    OPTIONAL. Opaque value used by the RP to maintain state between the logout request and the callback to the endpoint specified by the ``post_logout_redirect_uri`` query parameter.

Example redirect::

    http://localhost:8000/end-session/?id_token_hint=eyJhbGciOiJSUzI1NiIsImtpZCI6ImQwM...&post_logout_redirect_uri=http%3A%2F%2Frp.example.com%2Flogged-out%2F&state=c91c03ea6c46a86

**Logout consent prompt**

The standard defines that the logout flow should be interrupted to prompt the user for consent if the OpenID provider cannot verify that the request was made by the user.

We enforce this behavior by displaying a logout consent prompt if it detects any of the following conditions:

* If ``id_token_hint`` is not present or is invalid: not signed by this OP (or the client's secret for HS256), issued by another issuer, or belonging to a different user than the one logged in. Expired ID Tokens are accepted, as the `spec <https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout>`_ recommends.
* If ``post_logout_redirect_uri`` is not registered in the list of "Post Logout Redirect URIs".

If the user confirms the logout request, we continue the logout flow. The prompt never redirects back to the RP, as the `spec <https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout>`_ says. To modify the logout consent template create your own ``oidc_provider/end_session_prompt.html``.

**Other scenarios**

In some cases, there may be no valid redirect URI for the user after logging out (e.g., the OP could not find a post-logout URI). If the user ends up being logged out, the system will render the ``oidc_provider/end_session_completed.html`` template.

On the other hand, if the session remains active for any reason, the ``oidc_provider/end_session_failed.html`` template will be used.

Both templates will receive the ``{{ client }}`` variable in their context.

**Revoking tokens on logout**

Logging out ends the user's session at the OP, so the next authorization request asks them to log in again. Tokens already issued keep working until they expire. To revoke them, use the ``OIDC_AFTER_END_SESSION_HOOK`` :ref:`setting <settings>`. It runs before the user is logged out, so ``request.user`` is still available::

    # settings.py
    OIDC_AFTER_END_SESSION_HOOK = "myapp.hooks.revoke_tokens_on_logout"

    # myapp/hooks.py
    from oidc_provider.models import Token

    def revoke_tokens_on_logout(request, client=None, **kwargs):
        if request.user.is_authenticated and client:
            # Only the tokens of the client that logged out. Drop the client filter
            # to log the user out of every client.
            Token.objects.filter(user=request.user, client=client).delete()

``client`` is only set when the logout request had a valid ``id_token_hint``.

Front-Channel Logout
====================

With `Front-Channel Logout 1.0 <https://openid.net/specs/openid-connect-frontchannel-1_0.html>`_, when the user logs out at the OP, the browser loads a page of each client they logged in to during that session, so the clients can end their own sessions too.

Set the client's ``frontchannel_logout_uri`` in the admin (or with :ref:`dynamic registration <dynamicregistration>`). It must be an absolute ``https`` URL (``http`` is allowed for confidential clients) without a fragment, with the same scheme, host and port as one of the client's redirect URIs. If ``frontchannel_logout_session_required`` is enabled, the OP adds ``iss`` and ``sid`` to it::

    https://rp.example.com/frontchannel-logout?iss=https%3A%2F%2Fop.example.com&sid=dfsly1Ky-yJIUEGpAGsOpuORpI-3Xp9VncoCOjBMsaU

How it works:

* Clients with a Front-Channel or Back-Channel Logout URI get a ``sid`` (session ID) claim in their ID Tokens. It's the same for every client in the user's OP session, and it's kept on refresh. Clients without a logout URI get the same ID Tokens as before.
* The OP remembers, in the user's session, which of those clients the user logged in to.
* When the user logs out through the ``end_session_endpoint`` (including the logout consent prompt), the OP renders ``oidc_provider/end_session_frontchannel.html`` instead of redirecting. It loads each client's ``frontchannel_logout_uri`` in a hidden iframe, then goes to the ``post_logout_redirect_uri`` once they load (or after 5 seconds). With no redirect URI it just shows the logged-out message.

If no client with a ``frontchannel_logout_uri`` was used in the session, the logout works exactly as before.

On the client side, the page should end the session with that ``sid`` (after checking ``iss``), and must be allowed to load in an iframe from the OP (no ``X-Frame-Options: DENY``). Browsers that block third-party cookies won't send the client's cookies in that iframe when the client is on a different site than the OP, so prefer ``frontchannel_logout_session_required`` and the ``sid``, or use Back-Channel Logout.

Back-Channel Logout
===================

With `Back-Channel Logout 1.0 <https://openid.net/specs/openid-connect-backchannel-1_0.html>`_, the OP sends a request straight to each client's server, without the browser. It works even when the client's cookies are blocked or the client's pages aren't open.

Set the client's ``backchannel_logout_uri``. It must be an absolute ``https`` URL (``http`` is allowed for confidential clients) without a fragment. When the user logs out through the ``end_session_endpoint``, each client with this URI that the user logged in to during the session gets a ``POST`` with a ``logout_token`` form parameter.

The Logout Token is a JWT signed like the client's ID Tokens (``RS256`` or ``HS256``), with the ``typ`` header ``logout+jwt``::

    {
        "iss": "https://op.example.com",
        "sub": "248289761001",
        "aud": "client_id",
        "iat": 1797009640,
        "exp": 1797009760,
        "jti": "1cfbb56ace86491ea631d0b5df112b37",
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        "sid": "dfsly1Ky-yJIUEGpAGsOpuORpI-3Xp9VncoCOjBMsaU"
    }

It always has ``sub`` and ``sid``, so ``backchannel_logout_session_required`` is always met. The client must validate it as the `spec <https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation>`_ says and end the matching sessions.

The requests are sent in parallel, don't follow redirects, and time out after ``OIDC_BACKCHANNEL_LOGOUT_TIMEOUT`` seconds (default ``5``). A client that's down or returns an error never blocks the logout: the failure is logged as a warning by the ``oidc_provider.lib.utils.logout`` logger.

**Limits**

Both kinds of logout are only sent when the user logs out through the ``end_session_endpoint``. Logging out with Django's own ``LogoutView``, or a session that expires, doesn't notify clients. To log users out everywhere from your own logout view, redirect them to the ``end_session_endpoint`` instead.

Discovery lists ``frontchannel_logout_supported``, ``frontchannel_logout_session_supported``, ``backchannel_logout_supported`` and ``backchannel_logout_session_supported``.

Example RP iframe
=================

::

    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="ISO-8859-1">
        <title>RP Iframe</title>
    </head>
    <body onload="javascript:startChecking()">
        <iframe id="op-iframe" src="http://localhost:8000/check-session-iframe/" frameborder="0" width="0" height="0"></iframe>
    </body>
    <script>
        var targetOP = "http://localhost:8000";

        window.addEventListener("message", receiveMessage, false);

        function startChecking() {
                  checkStatus();
                  setInterval('checkStatus()', 1000*60); // every 60 seconds
        }

        function checkStatus() {
                  var clientId = '';
                  var sessionState = '';
                  var data = clientId + ' ' + sessionState;
                  document.getElementById('op-iframe').contentWindow.postMessage(data, targetOP);
        }

        function receiveMessage(event) {
            if (event.origin !== targetOP) {
                // Origin did not come from the OP.
                return;
            }
            if (event.data === 'unchanged') {
                // User is still logged in to the OP.
            } else if (event.data === 'changed') {
                // Perform re-authentication with prompt=none to obtain the current session state at the OP.
            } else {
                // Error.
                console.log('Something goes wrong!');
            }
        }
    </script>
    </html>


