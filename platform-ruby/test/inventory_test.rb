# frozen_string_literal: true

# The dashboard's Check now: the switches carry {id, at}, the next report
# answers it with refresh_id, once, and only while it is under two minutes old.
require_relative "test_helper"
require "tmpdir"

class InventoryCheckNowTest < Minitest::Test
  ID = "c" * 24

  class Woken
    attr_reader :count

    def initialize
      @count = 0
    end

    def run_now
      @count += 1
    end

    def stop(_wait = 0); end
  end

  def setup
    # Claim files go to a folder of this test's own.
    @folder = Dir.mktmpdir
    @saved_tmpdir = ENV["TMPDIR"]
    ENV["TMPDIR"] = @folder
    @config = { "v" => 1, "modules" => {}, "sync" => 60, "inventory_refresh" => nil }
    @sent = []
    @answer = { "ok" => true, "every" => 86_400 }
    @core = new_core
    @inventory = worker(@core)
  end

  def new_core
    test = self
    core = SiteGoose::Core.new("b" * 24, "secret", "https://collector.invalid")
    core.define_singleton_method(:request) do |_mod, path, method: "POST", body: nil, auth: :body, headers: nil|
      test.answer_for(path, body)
    end
    core
  end

  def worker(core)
    inventory = SiteGoose::Inventory.new(core, host: "web-1")
    inventory.instance_variable_get(:@job).stop
    inventory.instance_variable_set(:@job, Woken.new)
    inventory
  end

  def teardown
    @inventory.close
    ENV["TMPDIR"] = @saved_tmpdir
    FileUtils.remove_entry(@folder)
  end

  def answer_for(path, body)
    return SiteGoose::Response.new(200, {}, JSON.generate(@config)) if path.start_with?("/events/platform/config")

    @sent << body
    SiteGoose::Response.new(200, {}, JSON.generate(@answer))
  end

  def iso(seconds_ago = 0)
    (Time.now - seconds_ago).utc.iso8601(3)
  end

  def sync(refresh)
    @config["inventory_refresh"] = refresh
    @core.sync_switches
  end

  def woken(inventory = @inventory)
    inventory.instance_variable_get(:@job).count
  end

  def test_a_new_request_wakes_the_report_and_is_answered_once
    sync("id" => ID, "at" => iso)
    assert_equal 1, woken
    @inventory.report
    assert_equal ID, @sent.last["refresh_id"]
    sync("id" => ID, "at" => iso)
    assert_equal 1, woken
  end

  def test_a_failed_send_is_tried_on_the_next_fetch
    @answer = { "enabled" => false }
    sync("id" => ID, "at" => iso)
    @inventory.report
    sync("id" => ID, "at" => iso)
    assert_equal 2, woken
  end

  def test_old_missing_bad_or_switched_off_requests_are_ignored
    sync("id" => ID, "at" => iso(130))
    sync(nil)
    sync("id" => "not-an-id", "at" => iso)
    sync("id" => ID, "at" => "yesterday")
    @config["modules"] = { "inventory" => false }
    sync("id" => ID, "at" => iso)
    assert_equal 0, woken
  end

  def test_a_clock_a_little_behind_ours_still_answers
    sync("id" => ID, "at" => iso(-30))
    assert_equal 1, woken
    sync("id" => "d" * 24, "at" => iso(-90))
    assert_equal 1, woken
  end

  def test_one_process_on_the_machine_answers
    other_core = new_core
    other = worker(other_core)
    sync("id" => ID, "at" => iso)
    other_core.sync_switches
    assert_equal [1, 0], [woken, woken(other)]
  ensure
    other&.close
  end

  def test_a_failed_send_gives_the_request_back
    other_core = new_core
    other = worker(other_core)
    @answer = { "enabled" => false }
    sync("id" => ID, "at" => iso)
    @inventory.report
    other_core.sync_switches
    assert_equal 1, woken(other)
  ensure
    other&.close
  end

  def test_the_daily_report_carries_no_refresh_id
    @inventory.report
    refute @sent.last.key?("refresh_id")
  end
end
