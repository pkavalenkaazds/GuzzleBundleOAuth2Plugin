<?php

namespace Gregurco\Bundle\GuzzleBundleOAuth2Plugin\Middleware;

use Gregurco\Bundle\GuzzleBundleOAuth2Plugin\AccessToken;
use Gregurco\Bundle\GuzzleBundleOAuth2Plugin\GrantType\GrantTypeInterface;
use Gregurco\Bundle\GuzzleBundleOAuth2Plugin\GrantType\RefreshTokenGrantTypeInterface;
use GuzzleHttp\ClientInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

class PersistentOAuthMiddleware extends OAuthMiddleware
{
    /** @var SessionInterface */
    protected $session;

    /** @var string */
    protected $clientName;

    /**
     * Create a new Oauth2 subscriber.
     *
     * @param ClientInterface $client
     * @param GrantTypeInterface $grantType
     * @param RefreshTokenGrantTypeInterface $refreshTokenGrantType
     * @param SessionInterface $session
     * @param string $clientName
     */
    public function __construct(
        ClientInterface $client,
        GrantTypeInterface $grantType = null,
        RefreshTokenGrantTypeInterface $refreshTokenGrantType = null,
        RequestStack $requestStack,
        string $clientName
    ) {
        parent::__construct($client, $grantType, $refreshTokenGrantType);

        $this->session = $requestStack->getSession();
        $this->clientName = $clientName;
    }

    /**
     * Get a new access token.
     *
     * @return AccessToken|null
     */
    protected function acquireAccessToken()
    {
        $token = parent::acquireAccessToken();

        $this->storeTokenInSession($token);

        return $token;
    }

    /**
     * @param AccessToken $token
     */
    protected function storeTokenInSession(AccessToken $token)
    {
        $expires = $token->getExpires();

        $this->session->start();
        $this->session->set($this->clientName . '_token', [
            'token' => $token->getToken(),
            'type' => $token->getType(),
            'data' => array_merge($token->getData(), ['expires' => $expires->getTimestamp()]),
        ]);
        $this->session->save();
    }

    /**
     * @return null|AccessToken
     */
    public function getAccessToken()
    {
        if ($this->accessToken === null) {
            $this->restoreTokenFromSession();
        }

        return parent::getAccessToken();
    }

    protected function restoreTokenFromSession()
    {
        if ($this->session->has($this->clientName . '_token')) {
            $sessionTokenData = $this->session->get($this->clientName . '_token');

            $this->setAccessToken(new AccessToken(
                $sessionTokenData['token'],
                $sessionTokenData['type'],
                $sessionTokenData['data']
            ));
        }
    }
}
