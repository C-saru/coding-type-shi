import pytest
import os
import json
from pathlib import Path
from unittest.mock import patch, MagicMock
from modules.planner import APKPlanner, AnalysisTask, AnalysisPlan
from modules.ingester import APKInfo

@pytest.fixture
def temp_plans_dir(tmp_path):
    """Fixture to provide a temporary directory for saving plans."""
    return tmp_path / "plans"

@pytest.fixture
def planner(temp_plans_dir):
    """Fixture to provide an APKPlanner instance using a temporary directory."""
    with patch('modules.planner.Path') as mock_path:
        p = APKPlanner()
        p.plans_dir = temp_plans_dir
        p.plans_dir.mkdir(parents=True, exist_ok=True)
        return p

def create_mock_apk_info(**kwargs):
    """Helper to create APKInfo instances with default values."""
    defaults = {
        "file_path": "test.apk",
        "file_size": 1024,
        "md5": "d41d8cd98f00b204e9800998ecf8427e",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "is_valid": True,
        "package_name": "com.test.app",
        "has_native_libs": False,
        "has_unity_libs": False,
        "has_react_native": False,
        "has_flutter": False,
        "is_split_apk": False,
        "root_available": True
    }
    defaults.update(kwargs)

    # Since APKInfo is a Pydantic model with extra='forbid' by default in older versions,
    # or extra strict behavior, we can simply mock it entirely to bypass Pydantic errors.
    mock_apk_info = MagicMock()
    for k, v in defaults.items():
        setattr(mock_apk_info, k, v)

    # Special attributes that are arrays or string slices
    mock_apk_info.sha256 = defaults['sha256']
    mock_apk_info.package_name = defaults['package_name']

    return mock_apk_info


def test_standard_apk(planner):
    """Test standard APK analysis plan generation."""
    apk_info = create_mock_apk_info()
    plan = planner.create_plan(apk_info)

    assert plan.package_name == "com.test.app"
    assert len(plan.tasks) == 2
    assert {"jadx", "apktool"}.issubset(set(plan.recommended_tools))

    tools_in_tasks = [task.tool for task in plan.tasks]
    assert "jadx" in tools_in_tasks
    assert "apktool" in tools_in_tasks

def test_native_libs_no_root(planner):
    """Test APK with native libs and no root triggers frida_gadget."""
    apk_info = create_mock_apk_info(has_native_libs=True, root_available=False)
    plan = planner.create_plan(apk_info)

    tools_in_tasks = [task.tool for task in plan.tasks]
    assert "frida_gadget" in tools_in_tasks
    assert "jadx" in tools_in_tasks
    assert "frida_gadget" in plan.recommended_tools

def test_unity_framework(planner):
    """Test Unity framework triggers specific tools."""
    apk_info = create_mock_apk_info(has_unity_libs=True)
    plan = planner.create_plan(apk_info)

    tools_in_tasks = [task.tool for task in plan.tasks]
    assert "il2cppdumper" in tools_in_tasks
    assert "ghidra" in tools_in_tasks
    assert {"il2cppdumper", "ghidra"}.issubset(set(plan.recommended_tools))

def test_react_native_framework(planner):
    """Test React Native framework triggers hermes-dec and frida."""
    apk_info = create_mock_apk_info(has_react_native=True)
    plan = planner.create_plan(apk_info)

    tools_in_tasks = [task.tool for task in plan.tasks]
    assert "hermes-dec" in tools_in_tasks
    assert "frida" in tools_in_tasks
    assert {"hermes-dec", "frida"}.issubset(set(plan.recommended_tools))

def test_flutter_framework(planner):
    """Test Flutter framework triggers flutter_dump."""
    apk_info = create_mock_apk_info(has_flutter=True)
    plan = planner.create_plan(apk_info)

    tools_in_tasks = [task.tool for task in plan.tasks]
    assert "flutter_dump" in tools_in_tasks
    assert "flutter_dump" in plan.recommended_tools

def test_react_native_split_apk(planner):
    """Test React Native with Split APK triggers split_patcher."""
    apk_info = create_mock_apk_info(has_react_native=True, is_split_apk=True)
    plan = planner.create_plan(apk_info)

    tools_in_tasks = [task.tool for task in plan.tasks]
    assert "split_patcher" in tools_in_tasks
    assert "split_patcher" in plan.recommended_tools

def test_multiple_frameworks_priority(planner):
    """Test that multiple frameworks combine tasks and sort them by priority."""
    # This shouldn't normally happen but we test the planner's logic
    apk_info = create_mock_apk_info(
        has_unity_libs=True,
        has_flutter=True,
        has_native_libs=True,
        root_available=False
    )
    plan = planner.create_plan(apk_info)

    # Priority checks:
    # flutter_dump: 1
    # jadx: 1
    # apktool: 2
    # il2cppdumper: 2
    # ghidra: 3
    # frida_gadget: 3

    priorities = [task.priority for task in plan.tasks]
    assert priorities == sorted(priorities), "Tasks should be sorted by priority"

    tools_in_tasks = [task.tool for task in plan.tasks]
    expected_tools = ["flutter_dump", "jadx", "apktool", "il2cppdumper", "ghidra", "frida_gadget"]
    assert all(tool in tools_in_tasks for tool in expected_tools)

def test_save_and_load_plan(planner, temp_plans_dir):
    """Test that plans can be saved and loaded to/from JSON."""
    apk_info = create_mock_apk_info(has_react_native=True)
    # create_plan automatically calls save_plan
    plan = planner.create_plan(apk_info)

    # Check if the file was created
    expected_filename = f"{apk_info.sha256[:16]}_plan.json"
    plan_file = temp_plans_dir / expected_filename
    assert plan_file.exists(), f"Expected plan file {expected_filename} to be created."

    # Verify content
    with open(plan_file, "r") as f:
        data = json.load(f)
        assert data["package_name"] == "com.test.app"
        assert "hermes-dec" in data["recommended_tools"]

    # Test load_plan
    loaded_plan = planner.load_plan(apk_info.sha256)
    assert loaded_plan is not None
    assert loaded_plan.package_name == plan.package_name
    assert loaded_plan.total_tasks == plan.total_tasks
    assert len(loaded_plan.tasks) == len(plan.tasks)

def test_load_nonexistent_plan(planner):
    """Test loading a plan that does not exist returns None."""
    loaded_plan = planner.load_plan("nonexistent_hash_123456")
    assert loaded_plan is None
