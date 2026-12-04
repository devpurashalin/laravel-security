<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

use Illuminate\Routing\Controller;

final class BasicIdentityController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth.basic:basicfixture');
    }

    public function __invoke(): string
    {
        return 'controller executed';
    }
}
