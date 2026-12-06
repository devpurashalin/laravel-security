<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('security_incidents', function (Blueprint $t) {
            $t->timestamp('recorded_at')->nullable()->index();
            $t->boolean('event_times_verified')->default(false);
        });
        Schema::table('security_incident_occurrences', function (Blueprint $t) {
            $t->timestamp('recorded_at')->nullable();
        });
        Schema::table('security_incident_history', function (Blueprint $t) {
            $t->unsignedTinyInteger('format_version')->default(1);
        });
        Schema::create('security_incident_maintenance', function (Blueprint $t) {
            $t->string('scope', 64)->primary();
            $t->string('owner', 32)->nullable();
            $t->timestamp('lease_until')->nullable();
        });
        Schema::create('security_incident_retention_batches', function (Blueprint $t) {
            $t->string('id', 32)->primary();
            $t->string('scope', 64)->index();
            $t->string('tenant')->nullable();
            $t->string('state', 16)->index();
            $t->string('archive_id', 32)->nullable()->index();
            $t->text('manifest')->nullable();
            $t->string('digest', 64)->nullable();
            $t->unsignedBigInteger('bytes')->nullable();
            $t->timestamp('created_at');
            $t->timestamp('committed_at')->nullable();
        });
        Schema::create('security_incident_archive_capacity', function (Blueprint $t) {
            $t->string('scope', 64)->primary();
            $t->unsignedInteger('records')->default(0);
            $t->unsignedBigInteger('bytes')->default(0);
        });
        Schema::create('security_incident_archives', function (Blueprint $t) {
            $t->string('id', 32)->primary();
            $t->string('scope', 64)->index();
            $t->string('tenant')->nullable();
            $t->string('actor', 64);
            $t->string('batch_id', 32)->unique();
            $t->string('state', 16)->index();
            $t->unsignedBigInteger('bytes');
            $t->unsignedBigInteger('stored_bytes');
            $t->string('storage_key', 64);
            $t->text('manifest');
            $t->string('digest', 64);
            $t->text('wrapped_key')->nullable();
            $t->string('receipt', 64)->nullable();
            $t->timestamp('lease_until')->nullable();
            $t->timestamp('created_at')->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_incident_archives');
        Schema::dropIfExists('security_incident_archive_capacity');
        Schema::dropIfExists('security_incident_retention_batches');
        Schema::dropIfExists('security_incident_maintenance');
        Schema::table('security_incident_history', function (Blueprint $t) {
            $t->dropColumn('format_version');
        });
        Schema::table('security_incident_occurrences', function (Blueprint $t) {
            $t->dropColumn('recorded_at');
        });
        Schema::table('security_incidents', function (Blueprint $t) {
            $t->dropIndex(['recorded_at']);
            $t->dropColumn('recorded_at');
            $t->dropColumn('event_times_verified');
        });
    }
};
