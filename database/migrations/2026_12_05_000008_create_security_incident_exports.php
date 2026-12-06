<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_incident_export_capacity', function (Blueprint $t) {
            $t->string('scope', 64)->primary();
            $t->unsignedInteger('jobs')->default(0);
            $t->unsignedBigInteger('bytes')->default(0);
        });
        Schema::create('security_incident_exports', function (Blueprint $t) {
            $t->string('id', 32)->primary();
            $t->string('scope', 64)->index();
            $t->string('tenant')->nullable();
            $t->string('actor', 64);
            $t->string('format', 4);
            $t->text('filters');
            $t->string('state', 16)->index();
            $t->string('owner', 32)->nullable();
            $t->string('object', 32)->nullable();
            $t->timestamp('lease_until')->nullable();
            $t->text('wrapped_key')->nullable();
            $t->text('receipt')->nullable();
            $t->unsignedBigInteger('bytes')->nullable();
            $t->unsignedInteger('rows')->nullable();
            $t->string('digest', 64)->nullable();
            $t->timestamp('created_at');
            $t->timestamp('expires_at')->index();
            $t->index(['scope', 'tenant', 'actor']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_incident_exports');
        Schema::dropIfExists('security_incident_export_capacity');
    }
};
