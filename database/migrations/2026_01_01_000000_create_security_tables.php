<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_incidents', function (Blueprint $t) {
            $t->string('id', 64)->primary();
            $t->string('tenant')->nullable()->index();
            $t->unsignedSmallInteger('score');
            $t->string('action', 20);
            $t->text('payload');
            $t->unsignedBigInteger('occurrences')->default(1);
            $t->string('status', 20)->default('open')->index();
            $t->text('resolution')->nullable();
            $t->timestamp('first_seen');
            $t->timestamp('last_seen')->index();
        });
        Schema::create('security_policy_versions', function (Blueprint $t) {
            $t->string('application')->primary();
            $t->unsignedBigInteger('version');
        });
        Schema::create('security_audit_logs', function (Blueprint $t) {
            $t->id();
            $t->string('actor');
            $t->string('action');
            $t->text('details');
            $t->timestamp('created_at')->index();
        });
        Schema::create('security_integrity_baselines', function (Blueprint $t) {
            $t->string('path', 64)->primary();
            $t->text('filename');
            $t->string('hash', 64);
            $t->timestamp('created_at');
        });
        Schema::create('security_integrity_changes', function (Blueprint $t) {
            $t->id();
            $t->string('path', 64);
            $t->string('kind', 20);
            $t->string('hash', 64)->nullable();
            $t->timestamp('created_at')->index();
        });
    }

    public function down(): void
    {
        foreach (['security_policy_versions', 'security_integrity_changes', 'security_integrity_baselines', 'security_audit_logs', 'security_incidents'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
