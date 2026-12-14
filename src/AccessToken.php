<?php

namespace Gregurco\Bundle\GuzzleBundleOAuth2Plugin;

use InvalidArgumentException;

class AccessToken
{
    /** @var string */
    protected $token;

    /** @var \DateTime|null */
    protected $expires;

    /** @var string */
    protected $type;

    /** @var AccessToken|null */
    protected $refreshToken;

    /** @var array */
    protected $data;

    public function __construct($token, $type, array $data = [])
    {
        $this->token = $token;
        $this->type = $type;
        $this->data = $data;
        if (isset($data['expires'])) {
            $this->expires = new \DateTime();
            $this->expires->setTimestamp($data['expires']);
        } elseif (isset($data['expires_in'])) {
            $this->expires = new \DateTime();
            $this->expires->add(new \DateInterval(sprintf('PT%sS', $data['expires_in'])));
        }
        if (isset($data['refresh_token'])) {
            $this->refreshToken = new self($data['refresh_token'], 'refresh_token');
        }
    }

    public function isExpired()
    {
        return $this->expires !== null && $this->expires->getTimestamp() < time();
    }

    public function getExpires()
    {
        return $this->expires;
    }

    public function getData()
    {
        return $this->data;
    }

    public function getScope()
    {
        return isset($this->data['scope']) ? $this->data['scope'] : '';
    }

    public function getToken()
    {
        return $this->token;
    }

    public function getRefreshToken()
    {
        return $this->refreshToken;
    }

    public function getType()
    {
        return $this->type;
    }

    public function setRefreshToken(AccessToken $refreshToken)
    {
        if ($refreshToken->getType() != 'refresh_token') {
            throw new InvalidArgumentException(sprintf('Expected AccessToken to be "refresh_token" type, got "%s"', $refreshToken->getType()));
        }

        $this->refreshToken = $refreshToken;

        return $this;
    }
}
