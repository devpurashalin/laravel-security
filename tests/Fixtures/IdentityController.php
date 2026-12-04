<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

use Illuminate\Routing\Controller;

final class IdentityController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth:fixture');
    }

    public function __invoke(): string
    {
        return 'controller executed';
    }
}
