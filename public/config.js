// Supabase Configuration for Domain Auditor
const SUPABASE_URL = 'https://ceqfxnklwbjmudrefmit.supabase.co';
const SUPABASE_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImNlcWZ4bmtsd2JqbXVkcmVmbWl0Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzIwMzE2NzQsImV4cCI6MjA4NzYwNzY3NH0.oeYd1DBkf1RlwBjJPkZhpu7pt8JfsqNC4DeaYiQj9ho';

const _supabaseLib = window.supabase;
window.supabaseClient = _supabaseLib.createClient(SUPABASE_URL, SUPABASE_KEY);
const supabase = window.supabaseClient;
